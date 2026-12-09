use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, MouseEventKind, MouseButton},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    execute,
    event::EnableMouseCapture,
    event::DisableMouseCapture,
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, List, ListItem, Paragraph, Table, Row, Cell, Tabs, Scrollbar, ScrollbarOrientation},
    Frame, Terminal,
};
use std::io::{stdout, Stdout, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::net::{IpAddr, ToSocketAddrs};
use tokio::sync::{mpsc, Mutex};
use tokio::task;
use nodesec_core::{
    models::{NetworkConnection, NetworkProtocol, ConnectionState, Platform},
    network::{linux::LinuxNetworkMonitor, macos::MacOSNetworkMonitor, windows::WindowsNetworkMonitor, common::NetworkMonitor},
    threat::ThreatDetector,
};

const ORANGE: Color = Color::Rgb(249, 115, 22);
const GRAY: Color = Color::DarkGray;
const RED: Color = Color::Red;
const GREEN: Color = Color::Green;
const YELLOW: Color = Color::Yellow;
const WHITE: Color = Color::White;
const BLUE: Color = Color::Rgb(59, 130, 246);
const BLACK: Color = Color::Black;

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Dashboard,
    Connections,
    ProcessTree,
    ApplicationList,
    Graph,
    Alerts,
    Statistics,
    Audit,
    Reports,
    Devices,
    Settings,
}

impl Tab {
    fn label(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard",
            Tab::Connections => "Connections",
            Tab::ProcessTree => "Process Tree",
            Tab::ApplicationList => "Application List",
            Tab::Graph => "Connection Graph",
            Tab::Alerts => "Alerts",
            Tab::Statistics => "Statistics",
            Tab::Audit => "Audit",
            Tab::Reports => "Reports",
            Tab::Devices => "Devices",
            Tab::Settings => "Settings",
        }
    }
}

// Shared state types (matching GUI's nodesec-net-gui/src/state.rs)
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ThreatLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatLevel {
    fn color(&self) -> Color {
        match self {
            ThreatLevel::Safe => GREEN,
            ThreatLevel::Low => YELLOW,
            ThreatLevel::Medium => Color::Rgb(255, 165, 0),
            ThreatLevel::High => Color::Rgb(255, 100, 100),
            ThreatLevel::Critical => RED,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            ThreatLevel::Safe => "SAFE",
            ThreatLevel::Low => "LOW",
            ThreatLevel::Medium => "MED",
            ThreatLevel::High => "HIGH",
            ThreatLevel::Critical => "CRIT",
        }
    }
}

fn threat_level_from_score(score: u8) -> ThreatLevel {
    match score {
        0..=25 => ThreatLevel::Safe,
        26..=49 => ThreatLevel::Low,
        50..=74 => ThreatLevel::Medium,
        75..=89 => ThreatLevel::High,
        _ => ThreatLevel::Critical,
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionItem {
    pub connection: NetworkConnection,
    pub threat_level: ThreatLevel,
}

#[derive(Default, Clone)]
pub struct ConnectionStats {
    pub total: usize,
    pub active: usize,
    pub suspicious: usize,
    pub critical: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessTreeItem {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub user: Option<String>,
    pub connections: Vec<ConnectionItem>,
    pub children: Vec<ProcessTreeItem>,
    pub total_threat_score: u8,
    pub is_suspicious: bool,
}

impl ProcessTreeItem {
    pub fn from_connections(connections: &[ConnectionItem]) -> Vec<ProcessTreeItem> {
        use std::collections::HashMap;
        let mut process_map: HashMap<String, ProcessTreeItem> = HashMap::new();
        for item in connections {
            let conn = &item.connection;
            let map_key = if conn.pid == 0 && conn.process_name == "unknown" {
                format!("unknown:{}:{}", conn.src_port, conn.dst_port)
            } else {
                conn.pid.to_string()
            };
            let entry = process_map.entry(map_key.clone()).or_insert_with(|| {
                let display_name = if conn.pid == 0 && conn.process_name == "unknown" {
                    format!("unknown (port {})", conn.src_port)
                } else {
                    conn.process_name.clone()
                };
                ProcessTreeItem {
                    pid: conn.pid,
                    name: display_name,
                    path: conn.process_path.clone(),
                    user: conn.user.clone(),
                    connections: Vec::new(),
                    children: Vec::new(),
                    total_threat_score: 0,
                    is_suspicious: false,
                }
            });
            entry.connections.push(item.clone());
            entry.total_threat_score = entry.total_threat_score.max(item.connection.threat_score);
            entry.is_suspicious = entry.is_suspicious || item.connection.is_suspicious;
        }
        let mut processes: Vec<ProcessTreeItem> = process_map.into_values().collect();
        processes.sort_by(|a, b| b.total_threat_score.cmp(&a.total_threat_score));
        processes
    }
}

#[derive(Debug, Clone)]
pub struct AlertEntry {
    pub timestamp: String,
    pub process_name: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub pid: u32,
    pub threat_score: u8,
    pub is_suspicious: bool,
    pub dismissed: bool,
}

#[derive(Debug, Clone)]
pub struct IgnoreRule {
    pub id: String,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub pid: Option<u32>,
    pub port: Option<u16>,
    pub ip: Option<String>,
    pub protocol: Option<NetworkProtocol>,
    pub created: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct ActionLogEntry {
    pub timestamp: String,
    pub action: String,
    pub pid: u32,
    pub process_name: String,
    pub port: Option<u16>,
    pub ip: Option<String>,
    pub rule: String,
    pub success: bool,
    pub details: String,
}

#[derive(Debug, Clone)]
pub struct ScanSettings {
    pub scan_interval_seconds: u64,
    pub max_connections: usize,
    pub retention_seconds: u64,
    pub threat_threshold: u8,
    pub ignore_rules: Vec<IgnoreRule>,
    pub auto_refresh: bool,
    pub process_filter: String,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            scan_interval_seconds: 2,
            max_connections: 1000,
            retention_seconds: 300,
            threat_threshold: 50,
            ignore_rules: Vec::new(),
            auto_refresh: true,
            process_filter: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FilterSettings {
    pub process_name: String,
    pub pid: Option<u32>,
    pub connection_type: Option<String>,
    pub interface: String,
    pub min_threat_score: u8,
    pub max_threat_score: u8,
    pub only_suspicious: bool,
    pub protocol: Option<NetworkProtocol>,
}

impl FilterSettings {
    pub fn matches(&self, item: &ConnectionItem) -> bool {
        let conn = &item.connection;
        if !self.process_name.is_empty() {
            if !conn.process_name.to_lowercase().contains(&self.process_name.to_lowercase()) {
                return false;
            }
        }
        if let Some(pid) = self.pid {
            if conn.pid != pid {
                return false;
            }
        }
        if let Some(proto) = &self.protocol {
            if conn.protocol != *proto {
                return false;
            }
        }
        if self.only_suspicious && !conn.is_suspicious {
            return false;
        }
        if conn.threat_score < self.min_threat_score || conn.threat_score > self.max_threat_score {
            return false;
        }
        true
    }
}

// Graph node/edge for text-based graph
#[derive(Debug, Clone)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub threat_score: u8,
    pub connections: usize,
    pub pid: Option<u32>,
    pub is_process: bool,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
}

struct App {
    selected_tab: Tab,
    connections_arc: Arc<Mutex<Vec<ConnectionItem>>>,
    alerts_arc: Arc<Mutex<Vec<AlertEntry>>>,
    stats_arc: Arc<Mutex<ConnectionStats>>,
    connections: Vec<ConnectionItem>,
    alerts: Vec<AlertEntry>,
    stats: ConnectionStats,
    scroll_offsets: [usize; 11], // Per-tab scroll offsets
    selected_connection: Option<usize>,
    selected_process: Option<u32>,
    running: bool,
    last_update: Instant,
    rx: mpsc::Receiver<NetworkConnection>,
    platform: Platform,
    tabs_area: Rect,
    table_area: Rect,
    header_area: Rect,
    tab_regions: [Option<(u16, u16)>; 11],
    filter: FilterSettings,
    scan_settings: ScanSettings,
    action_log: Vec<ActionLogEntry>,
    selected_alert: Option<usize>,
    show_details_pane: bool,
    graph_nodes: Vec<GraphNode>,
    graph_edges: Vec<GraphEdge>,
    reverse_dns_cache: std::collections::HashMap<std::net::IpAddr, Option<String>>,
    terminated_pids: std::collections::HashSet<u32>,
    sort_by: SortBy,
    sort_ascending: bool,
    threat_detector: Arc<Mutex<ThreatDetector>>,
}

#[derive(Clone, Copy, PartialEq)]
enum SortBy {
    Name,
    Threat,
    Connections,
    PID,
}

impl App {
    async fn new(rx: mpsc::Receiver<NetworkConnection>, platform: Platform) -> Self {
        let connections_arc = Arc::new(Mutex::new(Vec::new()));
        let alerts_arc = Arc::new(Mutex::new(Vec::new()));
        let stats_arc = Arc::new(Mutex::new(ConnectionStats::default()));
        let threat_detector = Arc::new(Mutex::new(ThreatDetector::new()));
        Self {
            selected_tab: Tab::Dashboard,
            connections_arc: connections_arc.clone(),
            alerts_arc: alerts_arc.clone(),
            stats_arc: stats_arc.clone(),
            connections: Vec::new(),
            alerts: Vec::new(),
            stats: ConnectionStats::default(),
            scroll_offsets: [0; 11],
            selected_connection: None,
            selected_process: None,
            running: true,
            last_update: Instant::now(),
            rx,
            platform,
            tabs_area: Rect::default(),
            table_area: Rect::default(),
            header_area: Rect::default(),
            tab_regions: [None; 11],
            filter: FilterSettings::default(),
            scan_settings: ScanSettings::default(),
            action_log: Vec::new(),
            selected_alert: None,
            show_details_pane: true,
            graph_nodes: Vec::new(),
            graph_edges: Vec::new(),
            reverse_dns_cache: std::collections::HashMap::new(),
            terminated_pids: std::collections::HashSet::new(),
            sort_by: SortBy::Threat,
            sort_ascending: false,
            threat_detector,
        }
    }

    async fn refresh_data(&mut self) {
        self.connections = self.connections_arc.lock().await.clone();
        self.alerts = self.alerts_arc.lock().await.clone();
        self.stats = self.stats_arc.lock().await.clone();
    }

    async fn run(&mut self, terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
        let mut last_tick = Instant::now();
        loop {
            self.refresh_data().await;
            terminal.draw(|frame| self.render(frame))?;
            while let Ok(conn) = self.rx.try_recv() {
                if conn.process_name.starts_with("SCAN_ERROR:") {
                    let mut alerts = self.alerts_arc.lock().await;
                    alerts.insert(0, AlertEntry {
                        timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                        process_name: conn.process_name.strip_prefix("SCAN_ERROR: ").unwrap_or(&conn.process_name).to_string(),
                        dst_ip: conn.dst_ip.to_string(),
                        dst_port: conn.dst_port,
                        pid: conn.pid,
                        threat_score: conn.threat_score,
                        is_suspicious: conn.is_suspicious,
                        dismissed: false,
                    });
                    if alerts.len() > 100 { alerts.truncate(100); }
                } else {
                    let threat_score = {
                        let mut detector = self.threat_detector.lock().await;
                        detector.analyze(&conn)
                    };
                    let analyzed_conn = NetworkConnection {
                        threat_score,
                        is_suspicious: threat_score >= 50,
                        ..conn
                    };
                    self.add_connection(analyzed_conn).await;
                }
            }
            if event::poll(Duration::from_millis(50))? {
                match event::read()? {
                    Event::Key(key) => {
                        if key.kind == KeyEventKind::Press {
                            if self.handle_key(key.code).await? {
                                break;
                            }
                        }
                    }
                    Event::Mouse(mouse) => {
                        self.handle_mouse(mouse).await?;
                    }
                    _ => {}
                }
            }
            if last_tick.elapsed() >= Duration::from_secs(1) {
                self.update_stats().await;
                last_tick = Instant::now();
            }
        }
        Ok(())
    }

    fn has_selection(&self) -> bool {
        match self.selected_tab {
            Tab::Connections => self.selected_connection.is_some(),
            Tab::ProcessTree => self.selected_process.is_some(),
            Tab::ApplicationList => self.selected_connection.is_some(),
            Tab::Alerts => self.selected_alert.is_some(),
            Tab::Graph => self.selected_process.is_some(),
            _ => false,
        }
    }

    fn render_details_pane(&self, frame: &mut Frame, area: Rect) {
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(Span::styled("DETAILS", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        lines.push(Line::from(""));

        match self.selected_tab {
            Tab::Connections => {
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        let conn = &item.connection;
                        let threat_color = item.threat_level.color();
                        lines.push(Line::from(vec![
                            Span::styled("Process: ", Style::default().fg(GRAY)),
                            Span::styled(&conn.process_name, Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("PID: ", Style::default().fg(GRAY)),
                            Span::styled(conn.pid.to_string(), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Protocol: ", Style::default().fg(GRAY)),
                            Span::styled(format!("{:?}", conn.protocol), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("State: ", Style::default().fg(GRAY)),
                            Span::styled(format!("{:?}", conn.state), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Source: ", Style::default().fg(GRAY)),
                            Span::styled(format!("{}:{}", conn.src_ip, conn.src_port), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Destination: ", Style::default().fg(GRAY)),
                            Span::styled(format!("{}:{}", conn.dst_ip, conn.dst_port), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Threat Level: ", Style::default().fg(GRAY)),
                            Span::styled(item.threat_level.label(), Style::default().fg(threat_color).add_modifier(Modifier::BOLD)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Threat Score: ", Style::default().fg(GRAY)),
                            Span::styled(conn.threat_score.to_string(), Style::default().fg(threat_color)),
                        ]));
                        if let Some(path) = &conn.process_path {
                            lines.push(Line::from(vec![
                                Span::styled("Path: ", Style::default().fg(GRAY)),
                                Span::styled(path, Style::default().fg(WHITE)),
                            ]));
                        }
                        if let Some(cmd) = &conn.command_line {
                            lines.push(Line::from(vec![
                                Span::styled("Cmd: ", Style::default().fg(GRAY)),
                                Span::styled(cmd, Style::default().fg(GRAY)),
                            ]));
                        }
                        if let Some(user) = &conn.user {
                            lines.push(Line::from(vec![
                                Span::styled("User: ", Style::default().fg(GRAY)),
                                Span::styled(user, Style::default().fg(WHITE)),
                            ]));
                        }
                    }
                }
            }
            Tab::ProcessTree => {
                if let Some(pid) = self.selected_process {
                    let terminated = &self.terminated_pids;
                    let connections: Vec<ConnectionItem> = self.connections.iter()
                        .filter(|i| !terminated.contains(&i.connection.pid))
                        .cloned()
                        .collect();
                    let processes = ProcessTreeItem::from_connections(&connections);
                    if let Some(proc) = processes.iter().find(|p| p.pid == pid) {
                        let threat_color = match proc.total_threat_score {
                            0..=25 => GREEN,
                            26..=49 => YELLOW,
                            50..=74 => Color::Rgb(255, 165, 0),
                            75..=89 => Color::Rgb(255, 100, 100),
                            _ => RED,
                        };
                        let proc_name = proc.name.clone();
                        let proc_pid = proc.pid;
                        let proc_path = proc.path.clone();
                        let proc_user = proc.user.clone();
                        let proc_conns = proc.connections.len();
                        let proc_threat = proc.total_threat_score;
                        let proc_suspicious = proc.is_suspicious;
                        let proc_conns_vec = proc.connections.clone();
                        let threat_color_val = threat_color;
                        
                        lines.push(Line::from(vec![
                            Span::styled("Process: ", Style::default().fg(GRAY)),
                            Span::styled(proc_name, Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("PID: ", Style::default().fg(GRAY)),
                            Span::styled(proc_pid.to_string(), Style::default().fg(WHITE)),
                        ]));
                        if let Some(path) = proc_path {
                            lines.push(Line::from(vec![
                                Span::styled("Path: ", Style::default().fg(GRAY)),
                                Span::styled(path, Style::default().fg(WHITE)),
                            ]));
                        }
                        if let Some(user) = proc_user {
                            lines.push(Line::from(vec![
                                Span::styled("User: ", Style::default().fg(GRAY)),
                                Span::styled(user, Style::default().fg(WHITE)),
                            ]));
                        }
                        lines.push(Line::from(vec![
                            Span::styled("Connections: ", Style::default().fg(GRAY)),
                            Span::styled(proc_conns.to_string(), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Threat Score: ", Style::default().fg(GRAY)),
                            Span::styled(proc_threat.to_string(), Style::default().fg(threat_color_val)),
                        ]));
                        let status_text = if proc_suspicious { "SUSPICIOUS" } else { "OK" };
                        lines.push(Line::from(vec![
                            Span::styled("Status: ", Style::default().fg(GRAY)),
                            Span::styled(status_text, Style::default().fg(threat_color_val).add_modifier(Modifier::BOLD)),
                        ]));
                        lines.push(Line::from(""));
                        lines.push(Line::from(Span::styled("Connections:", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
                        for conn_item in &proc_conns_vec {
                            let threat_c = conn_item.threat_level.color();
                            lines.push(Line::from(vec![
                                Span::styled(format!("  {:?} -> {}:{} ", conn_item.connection.protocol, conn_item.connection.dst_ip, conn_item.connection.dst_port), Style::default().fg(GRAY)),
                                Span::styled(conn_item.threat_level.label(), Style::default().fg(threat_c)),
                            ]));
                        }
                    }
                }
            }
            Tab::ApplicationList => {
                if let Some(idx) = self.selected_connection {
                    let terminated = &self.terminated_pids;
                    let connections: Vec<ConnectionItem> = self.connections.iter()
                        .filter(|i| !terminated.contains(&i.connection.pid))
                        .cloned()
                        .collect();
                    use std::collections::HashMap;
                    let mut proc_map: HashMap<u32, (String, Vec<ConnectionItem>)> = HashMap::new();
                    for item in &connections {
                        let conn = &item.connection;
                        if conn.pid == 0 { continue; }
                        let entry = proc_map.entry(conn.pid).or_insert_with(|| (conn.process_name.clone(), Vec::new()));
                        entry.1.push(item.clone());
                    }
                    let mut apps: Vec<(u32, String, usize, u8)> = proc_map.into_iter()
                        .map(|(pid, (name, conns))| {
                            let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
                            (pid, name, conns.len(), max_threat)
                        })
                        .collect();
                    apps.sort_by(|a, b| {
                        match self.sort_by {
                            SortBy::Name => a.1.cmp(&b.1),
                            SortBy::Threat => b.3.cmp(&a.3),
                            SortBy::Connections => b.2.cmp(&a.2),
                            SortBy::PID => a.0.cmp(&b.0),
                        }
                    });
                    if !self.sort_ascending { apps.reverse(); }
                    if idx < apps.len() {
                        let (pid, name, conns_count, threat) = &apps[idx];
                        let threat_color = match *threat {
                            0..=25 => GREEN,
                            26..=49 => YELLOW,
                            50..=74 => Color::Rgb(255, 165, 0),
                            75..=89 => Color::Rgb(255, 100, 100),
                            _ => RED,
                        };
                        lines.push(Line::from(vec![
                            Span::styled("Application: ", Style::default().fg(GRAY)),
                            Span::styled(name.clone(), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("PID: ", Style::default().fg(GRAY)),
                            Span::styled(pid.to_string(), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Connections: ", Style::default().fg(GRAY)),
                            Span::styled(conns_count.to_string(), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Max Threat: ", Style::default().fg(GRAY)),
                            Span::styled(threat.to_string(), Style::default().fg(threat_color)),
                        ]));
                    }
                }
            }
            Tab::Alerts => {
                if let Some(idx) = self.selected_alert {
                    let mut sorted_alerts: Vec<AlertEntry> = self.alerts.clone();
                    sorted_alerts.sort_by(|a, b| b.threat_score.cmp(&a.threat_score)
                        .then_with(|| b.timestamp.cmp(&a.timestamp))
                        .then_with(|| a.pid.cmp(&b.pid))
                        .then_with(|| a.process_name.cmp(&b.process_name)));
                    if let Some(alert) = sorted_alerts.iter().filter(|a| !a.dismissed).nth(idx) {
                        let threat_color = if alert.threat_score >= 75 { RED } else { YELLOW };
                        let alert_process = alert.process_name.clone();
                        let alert_pid = alert.pid;
                        let alert_dst_ip = alert.dst_ip.clone();
                        let alert_dst_port = alert.dst_port;
                        let alert_threat = alert.threat_score;
                        let alert_timestamp = alert.timestamp.clone();
                        let alert_dismissed = alert.dismissed;
                        let threat_color_val = threat_color;
                        
                        lines.push(Line::from(vec![
                            Span::styled("Alert: ", Style::default().fg(GRAY)),
                            Span::styled(alert_process, Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("PID: ", Style::default().fg(GRAY)),
                            Span::styled(alert_pid.to_string(), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Destination: ", Style::default().fg(GRAY)),
                            Span::styled(format!("{}:{}", alert_dst_ip, alert_dst_port), Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Threat Score: ", Style::default().fg(GRAY)),
                            Span::styled(alert_threat.to_string(), Style::default().fg(threat_color_val)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Timestamp: ", Style::default().fg(GRAY)),
                            Span::styled(alert_timestamp, Style::default().fg(WHITE)),
                        ]));
                        lines.push(Line::from(vec![
                            Span::styled("Dismissed: ", Style::default().fg(GRAY)),
                            Span::styled(if alert_dismissed { "Yes" } else { "No" }, Style::default().fg(threat_color_val)),
                        ]));
                    }
                }
            }
            Tab::Graph => {
                if let Some(pid) = self.selected_process {
                    lines.push(Line::from(vec![
                        Span::styled("Graph Node: ", Style::default().fg(GRAY)),
                        Span::styled(format!("PID: {}", pid), Style::default().fg(WHITE)),
                    ]));
                    lines.push(Line::from(Span::styled("IPC connections shown in graph view.", Style::default().fg(GRAY))));
                }
            }
            _ => {
                lines.push(Line::from(Span::styled("Select an item to view details.", Style::default().fg(GRAY))));
            }
        }

        let paragraph = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title("DETAILS").border_style(Style::default().fg(ORANGE)))
            .wrap(ratatui::widgets::Wrap { trim: true });
        frame.render_widget(paragraph, area);
    }

    async fn reverse_dns_lookup(&self, ip: IpAddr) -> Option<String> {
        if let Some(cached) = self.reverse_dns_cache.get(&ip) {
            return cached.clone();
        }
        let ip_str = ip.to_string();
        let result = task::spawn_blocking(move || {
            let ip = ip_str.parse::<IpAddr>().ok()?;
            let addrs = (ip, 0).to_socket_addrs().ok()?;
            let mut iter = addrs;
            let addr = iter.next()?;
            Some(addr.to_string())
        }).await.ok().flatten();
        
        // Note: We can't mutate self.reverse_dns_cache here since self is immutable
        // In a real implementation, we'd use a shared cache with interior mutability
        result
    }

    async fn handle_key(&mut self, key: KeyCode) -> Result<bool> {
        match key {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(true),
            KeyCode::Tab => {
                let tabs = [
                    Tab::Dashboard, Tab::Connections, Tab::ProcessTree, Tab::ApplicationList,
                    Tab::Graph, Tab::Alerts, Tab::Statistics, Tab::Audit, Tab::Reports,
                    Tab::Devices, Tab::Settings,
                ];
                let idx = tabs.iter().position(|t| *t == self.selected_tab).unwrap_or(0);
                self.selected_tab = tabs[(idx + 1) % tabs.len()];
            }
            KeyCode::BackTab => {
                let tabs = [
                    Tab::Dashboard, Tab::Connections, Tab::ProcessTree, Tab::ApplicationList,
                    Tab::Graph, Tab::Alerts, Tab::Statistics, Tab::Audit, Tab::Reports,
                    Tab::Devices, Tab::Settings,
                ];
                let idx = tabs.iter().position(|t| *t == self.selected_tab).unwrap_or(0);
                self.selected_tab = tabs[(idx + tabs.len() - 1) % tabs.len()];
            }
            KeyCode::Up => {
                let idx = self.selected_tab as usize;
                if self.scroll_offsets[idx] > 0 { self.scroll_offsets[idx] -= 1; }
            }
            KeyCode::Down => {
                let idx = self.selected_tab as usize;
                self.scroll_offsets[idx] += 1;
            }
            KeyCode::PageUp => {
                let idx = self.selected_tab as usize;
                self.scroll_offsets[idx] = self.scroll_offsets[idx].saturating_sub(10);
            }
            KeyCode::PageDown => {
                let idx = self.selected_tab as usize;
                self.scroll_offsets[idx] += 10;
            }
            KeyCode::Char('1') => { self.selected_tab = Tab::Dashboard; }
            KeyCode::Char('2') => { self.selected_tab = Tab::Connections; }
            KeyCode::Char('3') => { self.selected_tab = Tab::ProcessTree; }
            KeyCode::Char('4') => { self.selected_tab = Tab::ApplicationList; }
            KeyCode::Char('5') => { self.selected_tab = Tab::Graph; }
            KeyCode::Char('6') => { self.selected_tab = Tab::Alerts; }
            KeyCode::Char('7') => { self.selected_tab = Tab::Statistics; }
            KeyCode::Char('8') => { self.selected_tab = Tab::Audit; }
            KeyCode::Char('9') => { self.selected_tab = Tab::Reports; }
            KeyCode::Char('0') => { self.selected_tab = Tab::Devices; }
            KeyCode::Char('-') => { self.selected_tab = Tab::Settings; }
            KeyCode::Char('f') => { self.selected_tab = Tab::Alerts; }
            KeyCode::Char(' ') => {
                // Toggle details pane
                self.show_details_pane = !self.show_details_pane;
            }
            KeyCode::Char('r') => {
                // Recenter graph
                self.compute_graph_layout();
            }
            KeyCode::Char('d') => {
                // Terminate selected
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        let pid = item.connection.pid;
                        let name = item.connection.process_name.clone();
                        self.terminate_process(pid, &name);
                    }
                }
            }
            KeyCode::Char('b') => {
                // Block IP
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        let ip = item.connection.dst_ip.to_string();
                        let pid = item.connection.pid;
                        let name = item.connection.process_name.clone();
                        self.block_ip(&ip, pid, &name);
                    }
                }
            }
            KeyCode::Char('p') => {
                // Block port
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        let port = item.connection.dst_port;
                        let pid = item.connection.pid;
                        let name = item.connection.process_name.clone();
                        self.block_port(port, pid, &name);
                    }
                }
            }
            KeyCode::Char('a') => {
                // Allow port
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        let port = item.connection.dst_port;
                        let pid = item.connection.pid;
                        let name = item.connection.process_name.clone();
                        self.allow_port(port, pid, &name);
                    }
                }
            }
            KeyCode::Char('i') => {
                // Add ignore rule
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        self.add_ignore_rule(item.connection.process_name.clone(), item.connection.process_path.clone(), item.connection.pid, Some(item.connection.dst_port), Some(item.connection.dst_ip.to_string()), Some(item.connection.protocol.clone()));
                    }
                }
            }
            KeyCode::Char('c') => {
                // Copy PID
                if let Some(idx) = self.selected_connection {
                    if let Some(item) = self.connections.get(idx) {
                        let _ = std::process::Command::new("pbcopy").arg(item.connection.pid.to_string()).output();
                    }
                }
            }
            KeyCode::Char('s') => {
                // Toggle sort ascending/descending
                self.sort_ascending = !self.sort_ascending;
            }
            KeyCode::Char('n') => { self.sort_by = SortBy::Name; }
            KeyCode::Char('t') => { self.sort_by = SortBy::Threat; }
            KeyCode::Char('c') => { self.sort_by = SortBy::Connections; }
            KeyCode::Char('p') => { self.sort_by = SortBy::PID; }
            _ => {}
        }
        Ok(false)
    }

    async fn handle_mouse(&mut self, mouse: crossterm::event::MouseEvent) -> Result<()> {
        let mouse_col = mouse.column as u16;
        let mouse_row = mouse.row as u16;
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if self.tabs_area.contains((mouse_col, mouse_row).into()) {
                    for (i, region) in self.tab_regions.iter().enumerate() {
                        if let Some((x_start, x_end)) = region {
                            if mouse_col >= *x_start && mouse_col < *x_end {
                                let tabs = [
                                    Tab::Dashboard, Tab::Connections, Tab::ProcessTree, Tab::ApplicationList,
                                    Tab::Graph, Tab::Alerts, Tab::Statistics, Tab::Audit, Tab::Reports,
                                    Tab::Devices, Tab::Settings,
                                ];
                                self.selected_tab = tabs[i];
                                break;
                            }
                        }
                    }
                } else if self.selected_tab == Tab::Connections && self.table_area.contains((mouse_col, mouse_row).into()) {
                    let relative_y = mouse_row.saturating_sub(self.table_area.y);
                    if relative_y >= 1 {
                        let row_index = (relative_y - 1) as usize + self.scroll_offsets[self.selected_tab as usize];
                        if row_index < self.connections.len() {
                            self.selected_connection = Some(row_index);
                        }
                    }
                } else if self.selected_tab == Tab::ProcessTree && self.table_area.contains((mouse_col, mouse_row).into()) {
                    let relative_y = mouse_row.saturating_sub(self.table_area.y);
                    if relative_y >= 1 {
                        let row_index = (relative_y - 1) as usize + self.scroll_offsets[self.selected_tab as usize];
                        // Get process list and select
                        let terminated = &self.terminated_pids;
                        let connections: Vec<ConnectionItem> = self.connections.iter()
                            .filter(|i| !terminated.contains(&i.connection.pid))
                            .cloned()
                            .collect();
                        let processes = ProcessTreeItem::from_connections(&connections);
                        if row_index < processes.len() {
                            self.selected_process = Some(processes[row_index].pid);
                        }
                    }
                } else if self.selected_tab == Tab::ApplicationList && self.table_area.contains((mouse_col, mouse_row).into()) {
                    let relative_y = mouse_row.saturating_sub(self.table_area.y);
                    if relative_y >= 1 {
                        let row_index = (relative_y - 1) as usize + self.scroll_offsets[self.selected_tab as usize];
                        let terminated = &self.terminated_pids;
                        let connections: Vec<&ConnectionItem> = self.connections.iter()
                            .filter(|i| !terminated.contains(&i.connection.pid))
                            .collect();
                        use std::collections::HashMap;
                        let mut proc_map: HashMap<u32, (String, Vec<&ConnectionItem>)> = HashMap::new();
                        for item in &connections {
                            let conn = &item.connection;
                            if conn.pid == 0 { continue; }
                            let entry = proc_map.entry(conn.pid).or_insert_with(|| (conn.process_name.clone(), Vec::new()));
                            entry.1.push(item);
                        }
                        let mut apps: Vec<(u32, String, usize, u8)> = proc_map.into_iter()
                            .map(|(pid, (name, conns))| {
                                let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
                                (pid, name, conns.len(), max_threat)
                            })
                            .collect();
                        apps.sort_by(|a, b| {
                            match self.sort_by {
                                SortBy::Name => a.1.cmp(&b.1),
                                SortBy::Threat => b.3.cmp(&a.3),
                                SortBy::Connections => b.2.cmp(&a.2),
                                SortBy::PID => a.0.cmp(&b.0),
                            }
                        });
                        if !self.sort_ascending { apps.reverse(); }
                        if row_index < apps.len() {
                            self.selected_connection = Some(row_index);
                        }
                    }
                }
            }
            MouseEventKind::ScrollUp => {
                let idx = self.selected_tab as usize;
                if self.scroll_offsets[idx] > 0 { self.scroll_offsets[idx] -= 3; }
            }
            MouseEventKind::ScrollDown => {
                let idx = self.selected_tab as usize;
                self.scroll_offsets[idx] += 3;
            }
            _ => {}
        }
        Ok(())
    }

    async fn add_connection(&mut self, conn: NetworkConnection) {
        if self.terminated_pids.contains(&conn.pid) {
            return;
        }
        if self.filter.matches(&ConnectionItem { connection: conn.clone(), threat_level: threat_level_from_score(conn.threat_score) }) {
            let threat_level = threat_level_from_score(conn.threat_score);
            let mut conns = self.connections_arc.lock().await;
            conns.insert(0, ConnectionItem { connection: conn.clone(), threat_level });
            if conns.len() > self.scan_settings.max_connections {
                conns.truncate(self.scan_settings.max_connections);
            }
            drop(conns);
        }
        if conn.is_suspicious {
            let mut alerts = self.alerts_arc.lock().await;
            alerts.insert(0, AlertEntry {
                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                process_name: conn.process_name.clone(),
                dst_ip: conn.dst_ip.to_string(),
                dst_port: conn.dst_port,
                pid: conn.pid,
                threat_score: conn.threat_score,
                is_suspicious: conn.is_suspicious,
                dismissed: false,
            });
            if alerts.len() > 100 { alerts.truncate(100); }
            drop(alerts);
        }
        let mut stats = self.stats_arc.lock().await;
        stats.total += 1;
        if conn.is_suspicious { stats.suspicious += 1; }
        if threat_level_from_score(conn.threat_score) == ThreatLevel::Critical { stats.critical += 1; }
    }

    async fn update_stats(&mut self) {
        let mut stats = self.stats_arc.lock().await;
        let connections = self.connections_arc.lock().await;
        stats.active = connections.len();
    }

    fn add_action_log(&mut self, action: &str, pid: u32, process_name: &str, port: Option<u16>, ip: Option<&str>, rule: &str, success: bool, details: &str) {
        self.action_log.insert(0, ActionLogEntry {
            timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
            action: action.to_string(),
            pid,
            process_name: process_name.to_string(),
            port,
            ip: ip.map(|s| s.to_string()),
            rule: rule.to_string(),
            success,
            details: details.to_string(),
        });
        if self.action_log.len() > 1000 { self.action_log.truncate(1000); }
    }

    fn terminate_process(&mut self, pid: u32, process_name: &str) {
        #[cfg(target_os = "macos")]
        { let _ = std::process::Command::new("kill").args(["-9", &pid.to_string()]).output(); }
        #[cfg(target_os = "linux")]
        { let _ = std::process::Command::new("kill").args(["-9", &pid.to_string()]).output(); }
        #[cfg(target_os = "windows")]
        { let _ = std::process::Command::new("taskkill").args(["/F", "/PID", &pid.to_string()]).output(); }
        self.terminated_pids.insert(pid);
        self.add_action_log("Terminate", pid, process_name, None, None, "SIGKILL", true, &format!("Terminated process {} (PID: {})", process_name, pid));
    }

    fn block_ip(&mut self, ip: &str, pid: u32, process_name: &str) {
        #[cfg(target_os = "macos")]
        { let _ = std::process::Command::new("pfctl").args(["-a", "nodesec", "-f", "-"]).stdin(std::process::Stdio::piped()).output(); }
        #[cfg(target_os = "linux")]
        { let _ = std::process::Command::new("iptables").args(["-A", "OUTPUT", "-d", ip, "-j", "DROP"]).output(); }
        #[cfg(target_os = "windows")]
        { let _ = std::process::Command::new("netsh").args(["advfirewall", "firewall", "add", "rule", "name=Nodesec_Block_IP", "dir=out", "action=block", &format!("remoteip={}", ip)]).output(); }
        self.add_action_log("BlockIP", pid, process_name, None, Some(ip), &format!("Block IP {}", ip), true, &format!("Blocked IP {} for process {}", ip, process_name));
    }

    fn block_port(&mut self, port: u16, pid: u32, process_name: &str) {
        #[cfg(target_os = "macos")]
        { let _rule = format!("block out proto tcp from any to any port {}", port); let _ = std::process::Command::new("pfctl").args(["-a", "nodesec", "-f", "-"]).stdin(std::process::Stdio::piped()).output(); }
        #[cfg(target_os = "linux")]
        { let _ = std::process::Command::new("iptables").args(["-A", "OUTPUT", "-p", "tcp", "--dport", &port.to_string(), "-j", "DROP"]).output(); }
        #[cfg(target_os = "windows")]
        { let _ = std::process::Command::new("netsh").args(["advfirewall", "firewall", "add", "rule", "name=Nodesec_Block_Port", "dir=out", "action=block", "protocol=TCP", &format!("remoteport={}", port)]).output(); }
        self.add_action_log("BlockPort", pid, process_name, Some(port), None, &format!("Block port {}", port), true, &format!("Blocked port {} for process {}", port, process_name));
    }

    fn allow_port(&mut self, port: u16, pid: u32, process_name: &str) {
        #[cfg(target_os = "macos")]
        { let _ = std::process::Command::new("pfctl").args(["-a", "nodesec", "-F", "rules"]).output(); }
        #[cfg(target_os = "linux")]
        { let _ = std::process::Command::new("iptables").args(["-D", "OUTPUT", "-p", "tcp", "--dport", &port.to_string(), "-j", "DROP"]).output(); }
        #[cfg(target_os = "windows")]
        { let _ = std::process::Command::new("netsh").args(["advfirewall", "firewall", "delete", "rule", "name=Nodesec_Block_Port", "dir=out", "protocol=TCP", &format!("remoteport={}", port)]).output(); }
        self.add_action_log("AllowPort", pid, process_name, Some(port), None, &format!("Allow port {}", port), true, &format!("Allowed port {} for process {}", port, process_name));
    }

    fn add_ignore_rule(&mut self, process_name: String, process_path: Option<String>, pid: u32, port: Option<u16>, ip: Option<String>, protocol: Option<NetworkProtocol>) {
        let id = format!("excl-{}-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), rand::random::<u32>());
        let rule = IgnoreRule {
            id,
            process_name: Some(process_name.clone()),
            process_path,
            pid: Some(pid),
            port,
            ip: ip.clone(),
            protocol,
            created: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            description: format!("Ignore process: {} (PID: {})", process_name, pid),
        };
        self.scan_settings.ignore_rules.push(rule);
        self.add_action_log("IgnoreRuleAdd", pid, &process_name, port, ip.as_deref(), &format!("Added ignore rule: {}", process_name), true, &format!("Added ignore rule for {}", process_name));
    }

    fn remove_ignore_rule(&mut self, index: usize) {
        if let Some(rule) = self.scan_settings.ignore_rules.get(index).cloned() {
            self.scan_settings.ignore_rules.remove(index);
            self.add_action_log("IgnoreRuleRemove", rule.pid.unwrap_or(0), &rule.process_name.unwrap_or_default(), rule.port, rule.ip.as_deref(), &format!("Removed ignore rule: {}", rule.description), true, &format!("Removed ignore rule: {}", rule.description));
        }
    }

    fn should_ignore(&self, conn: &NetworkConnection) -> bool {
        self.scan_settings.ignore_rules.iter().any(|r| {
            if let Some(name) = &r.process_name {
                if !conn.process_name.contains(name) { return false; }
            }
            if let Some(pid) = r.pid {
                if conn.pid != pid { return false; }
            }
            if let Some(port) = r.port {
                if conn.dst_port != port && conn.src_port != port { return false; }
            }
            if let Some(ip) = &r.ip {
                if conn.dst_ip.to_string() != *ip && conn.src_ip.to_string() != *ip { return false; }
            }
            true
        })
    }

    fn sort_connections(&mut self) {
        // Count connections per PID for Connections sort
        use std::collections::HashMap;
        let mut conn_counts: HashMap<u32, usize> = HashMap::new();
        for item in &self.connections {
            *conn_counts.entry(item.connection.pid).or_insert(0) += 1;
        }
        self.connections.sort_by(|a, b| {
            match self.sort_by {
                SortBy::Name => a.connection.process_name.cmp(&b.connection.process_name),
                SortBy::Threat => b.connection.threat_score.cmp(&a.connection.threat_score),
                SortBy::Connections => {
                    let a_count = conn_counts.get(&a.connection.pid).unwrap_or(&0);
                    let b_count = conn_counts.get(&b.connection.pid).unwrap_or(&0);
                    b_count.cmp(a_count)
                }
                SortBy::PID => a.connection.pid.cmp(&b.connection.pid),
            }
        });
        if !self.sort_ascending {
            self.connections.reverse();
        }
    }

    fn compute_graph_layout(&mut self) {
        let terminated = &self.terminated_pids;
        let conns: Vec<&NetworkConnection> = self.connections.iter()
            .filter(|i| !terminated.contains(&i.connection.pid))
            .map(|i| &i.connection)
            .collect();
        if conns.is_empty() { return; }
        let mut nodes: std::collections::HashMap<String, GraphNode> = std::collections::HashMap::new();
        let mut edges: Vec<GraphEdge> = Vec::new();
        let mut listener_map: std::collections::HashMap<(std::net::IpAddr, u16), String> = std::collections::HashMap::new();
        for conn in &conns {
            if conn.state == ConnectionState::Listen && conn.pid != 0 {
                listener_map.entry((conn.src_ip, conn.src_port)).or_insert(format!("proc_{}", conn.pid));
            }
        }
        for conn in &conns {
            if conn.pid == 0 { continue; }
            let id = format!("proc_{}", conn.pid);
            let node = GraphNode { id: id.clone(), label: conn.process_name.clone(), threat_score: conn.threat_score, connections: 1, pid: Some(conn.pid), is_process: true, x: 0, y: 0 };
            nodes.entry(id).and_modify(|n| { n.connections += 1; n.threat_score = n.threat_score.max(conn.threat_score); }).or_insert(node);
        }
        for conn in &conns {
            if let Some(listener_id) = listener_map.get(&(conn.dst_ip, conn.dst_port)) {
                let from_id = format!("proc_{}", conn.pid);
                if from_id != *listener_id && nodes.contains_key(listener_id) && nodes.contains_key(&from_id) {
                    edges.push(GraphEdge { from: from_id, to: listener_id.clone() });
                }
            }
        }
        let node_ids: Vec<String> = nodes.keys().cloned().collect();
        let n = node_ids.len();
        if n == 0 { return; }
        let cols = ((n as f64).sqrt().ceil() as i32).max(1);
        let rows = ((n as i32 + cols - 1) / cols).max(1);
        let cell_w = 400;
        let cell_h = 220;
        for (i, id) in node_ids.iter().enumerate() {
            let row = i / cols as usize;
            let col = i % cols as usize;
            if let Some(node) = nodes.get_mut(id) {
                node.x = (col as i32 - cols as i32 / 2) * cell_w;
                node.y = (row as i32 - rows as i32 / 2) * cell_h;
            }
        }
        self.graph_nodes = nodes.into_values().collect();
        self.graph_edges = edges;
    }

    fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(3),
            ])
            .split(area);
        self.header_area = chunks[0];
        self.tabs_area = chunks[1];
        self.table_area = chunks[2];
        self.render_header(frame, chunks[0]);
        self.render_tabs(frame, chunks[1]);
        
        // Split content area: main table on left, details pane on right (if item selected)
        let content_area = chunks[2];
        if self.has_selection() {
            let detail_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
                .split(content_area);
            self.table_area = detail_chunks[0];
            self.render_content(frame, detail_chunks[0]);
            self.render_details_pane(frame, detail_chunks[1]);
        } else {
            self.table_area = content_area;
            self.render_content(frame, content_area);
        }
        self.render_footer(frame, chunks[3]);
    }

    fn render_header(&self, frame: &mut Frame, area: Rect) {
        let status = if self.running { "LIVE" } else { "PAUSED" };
        let status_color = if self.running { GREEN } else { YELLOW };
        let header = Paragraph::new(
            Line::from(vec![
                Span::styled("NODESEC NETWORK ", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
                Span::styled(format!("[{}]", status), Style::default().fg(status_color).add_modifier(Modifier::BOLD)),
                Span::raw("  "),
                Span::styled(format!("Platform: {:?}", self.platform), Style::default().fg(GRAY)),
                Span::raw("  "),
                Span::styled(format!("Connections: {}", self.stats.total), Style::default().fg(GRAY)),
                Span::raw("  "),
                Span::styled(format!("Tab: {}", self.selected_tab.label()), Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            ])
        )
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(ORANGE)));
        frame.render_widget(header, area);
    }

    fn render_tabs(&mut self, frame: &mut Frame, area: Rect) {
        let tab_labels: Vec<&str> = [
            Tab::Dashboard, Tab::Connections, Tab::ProcessTree, Tab::ApplicationList,
            Tab::Graph, Tab::Alerts, Tab::Statistics, Tab::Audit, Tab::Reports,
            Tab::Devices, Tab::Settings,
        ].iter().map(|t| t.label()).collect();
        let divider = " | ";
        let divider_width = divider.len() as u16;
        let total_width = area.width.saturating_sub(2);
        let tab_count = tab_labels.len() as u16;
        let divider_total = divider_width * (tab_count.saturating_sub(1));
        let content_width = total_width.saturating_sub(divider_total);
        let equal_tab_width = content_width / tab_count;
        let mut x = area.x + 1;
        for (i, label) in tab_labels.iter().enumerate() {
            let label_width = label.len() as u16;
            // Use equal_tab_width for all tabs to match Tabs widget internal layout
            let region_width = equal_tab_width + if i < tab_labels.len() - 1 { divider_width } else { 0 };
            self.tab_regions[i] = Some((x, x.saturating_add(region_width)));
            x = x.saturating_add(region_width);
        }
        let tabs = Tabs::new(tab_labels)
            .select(self.selected_tab as usize)
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::White)))
            .style(Style::default().fg(GRAY))
            .highlight_style(Style::default().fg(Color::White).bg(Color::Black).add_modifier(Modifier::BOLD))
            .divider(Span::raw(" | "));
        frame.render_widget(tabs, area);
    }

    fn render_content(&mut self, frame: &mut Frame, area: Rect) {
        match self.selected_tab {
            Tab::Dashboard => self.render_dashboard(frame, area),
            Tab::Connections => self.render_connections(frame, area),
            Tab::ProcessTree => self.render_process_tree(frame, area),
            Tab::ApplicationList => self.render_application_list(frame, area),
            Tab::Graph => self.render_graph(frame, area),
            Tab::Alerts => self.render_alerts(frame, area),
            Tab::Statistics => self.render_statistics(frame, area),
            Tab::Audit => self.render_audit(frame, area),
            Tab::Reports => self.render_reports(frame, area),
            Tab::Devices => self.render_devices(frame, area),
            Tab::Settings => self.render_settings(frame, area),
        }
    }

    fn render_dashboard(&mut self, frame: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(6), Constraint::Min(10)])
            .split(area);
        // Stat cards
        self.render_stat_cards(frame, chunks[0]);
        // Recent activity
        self.render_recent_activity(frame, chunks[1]);
    }

    fn render_stat_cards(&self, frame: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(25), Constraint::Percentage(25), Constraint::Percentage(25), Constraint::Percentage(25)])
            .split(area);
        let cards = [
            (format!("{}", self.stats.total), "Total Scanned", WHITE),
            (format!("{}", self.stats.active), "Active Now", GREEN),
            (format!("{}", self.stats.suspicious), "Suspicious", RED),
            (format!("{}", self.stats.critical), "Critical", YELLOW),
        ];
        for (i, (value, label, color)) in cards.iter().enumerate() {
            let card = Paragraph::new(
                Line::from(vec![
                    Span::styled(value.as_str(), Style::default().fg(*color).add_modifier(Modifier::BOLD)),
                    Span::raw("\n"),
                    Span::styled(*label, Style::default().fg(GRAY).add_modifier(Modifier::BOLD)),
                ])
            )
            .alignment(Alignment::Center)
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(*color)));
            frame.render_widget(card, chunks[i]);
        }
    }

    fn render_recent_activity(&self, frame: &mut Frame, area: Rect) {
        let terminated = &self.terminated_pids;
        let recent: Vec<&ConnectionItem> = self.connections.iter()
            .rev()
            .take(10)
            .filter(|i| !terminated.contains(&i.connection.pid))
            .collect();
        let items: Vec<ListItem> = recent.iter()
            .map(|item| {
                let conn = &item.connection;
                let time = chrono::DateTime::from_timestamp(conn.timestamp as i64, 0)
                    .map(|dt| dt.with_timezone(&chrono::Local).format("%H:%M:%S").to_string())
                    .unwrap_or_default();
                let threat_color = item.threat_level.color();
                ListItem::new(Line::from(vec![
                    Span::styled(time, Style::default().fg(GRAY)),
                    Span::raw("  "),
                    Span::styled(&conn.process_name, Style::default().fg(WHITE)),
                    Span::raw("  "),
                    Span::styled(format!("{} -> {}", conn.src_ip, conn.dst_ip), Style::default().fg(GRAY)),
                    Span::raw("  "),
                    Span::styled(item.threat_level.label(), Style::default().fg(threat_color)),
                ]))
            })
            .collect();
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Recent Activity").border_style(Style::default().fg(Color::White)));
        frame.render_widget(list, area);
    }

    fn render_connections(&mut self, frame: &mut Frame, area: Rect) {
        let filtered: Vec<&ConnectionItem> = self.connections.iter()
            .filter(|i| !self.terminated_pids.contains(&i.connection.pid) && self.filter.matches(i))
            .collect();
        // Sort
        let mut sorted: Vec<&ConnectionItem> = filtered.clone();
        // Count connections per PID for Connections sort
        use std::collections::HashMap;
        let mut conn_counts: HashMap<u32, usize> = HashMap::new();
        for item in &sorted {
            *conn_counts.entry(item.connection.pid).or_insert(0) += 1;
        }
        sorted.sort_by(|a, b| {
            match self.sort_by {
                SortBy::Name => a.connection.process_name.cmp(&b.connection.process_name),
                SortBy::Threat => b.connection.threat_score.cmp(&a.connection.threat_score),
                SortBy::Connections => {
                    let a_count = conn_counts.get(&a.connection.pid).unwrap_or(&0);
                    let b_count = conn_counts.get(&b.connection.pid).unwrap_or(&0);
                    b_count.cmp(a_count)
                }
                SortBy::PID => a.connection.pid.cmp(&b.connection.pid),
            }
        });
        if !self.sort_ascending {
            sorted.reverse();
        }
        let rows: Vec<Row> = sorted.iter()
            .skip(self.scroll_offsets[self.selected_tab as usize])
            .take(area.height as usize - 2)
            .enumerate()
            .map(|(i, item)| {
                let conn = &item.connection;
                let threat_color = item.threat_level.color();
                let selected = self.selected_connection == Some(self.scroll_offsets[self.selected_tab as usize] + i);
                let style = if selected {
                    Style::default().fg(Color::White).bg(Color::Black).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(GRAY)
                };
                let src = format!("{}:{}", conn.src_ip, conn.src_port);
                let dst = format!("{}:{}", conn.dst_ip, conn.dst_port);
                let proto = format!("{:?}", conn.protocol);
                let time = chrono::DateTime::from_timestamp(conn.timestamp as i64, 0)
                    .map(|dt| dt.with_timezone(&chrono::Local).format("%H:%M:%S").to_string())
                    .unwrap_or_default();
                Row::new(vec![
                    Cell::from(format!("{}", if selected { ">" } else { " " })),
                    Cell::from(time),
                    Cell::from(conn.pid.to_string()),
                    Cell::from(conn.process_name.clone()),
                    Cell::from(proto),
                    Cell::from(src),
                    Cell::from(dst),
                    Cell::from(item.threat_level.label()).style(Style::default().fg(threat_color)),
                    Cell::from(conn.threat_score.to_string()).style(Style::default().fg(threat_color)),
                ]).style(style)
            })
            .collect();
        let header = Row::new(vec![
            Cell::from(" ").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Time").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("PID").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Process").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Proto").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Source").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Destination").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Threat").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Score").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
        ]);
        let table = Table::new(rows, [
            Constraint::Length(2),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(20),
            Constraint::Length(6),
            Constraint::Length(20),
            Constraint::Length(20),
            Constraint::Length(8),
            Constraint::Length(6),
        ])
        .header(header)
        .block(Block::default()
            .borders(Borders::ALL)
            .title("Live Connections")
            .border_style(Style::default().fg(Color::White)))
        .column_spacing(1);
        frame.render_widget(table, area);
    }

    fn render_process_tree(&mut self, frame: &mut Frame, area: Rect) {
        let terminated = &self.terminated_pids;
        let connections: Vec<ConnectionItem> = self.connections.iter()
            .filter(|i| !terminated.contains(&i.connection.pid))
            .cloned()
            .collect();
        let processes = ProcessTreeItem::from_connections(&connections);
        let items: Vec<ListItem> = processes.iter()
            .skip(self.scroll_offsets[self.selected_tab as usize])
            .take(area.height as usize - 2)
            .map(|proc| {
                let threat_color = match proc.total_threat_score {
                    0..=25 => GREEN,
                    26..=49 => YELLOW,
                    50..=74 => Color::Rgb(255, 165, 0),
                    75..=89 => Color::Rgb(255, 100, 100),
                    _ => RED,
                };
                let is_selected = self.selected_process == Some(proc.pid);
                ListItem::new(Line::from(vec![
                    Span::styled(if is_selected { ">" } else { " " }, Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
                    Span::raw(" "),
                    Span::styled(&proc.name, Style::default().fg(WHITE)),
                    Span::raw("  "),
                    Span::styled(format!("PID:{}", proc.pid), Style::default().fg(GRAY)),
                    Span::raw("  "),
                    Span::styled(format!("Conns:{}", proc.connections.len()), Style::default().fg(GRAY)),
                    Span::raw("  "),
                    Span::styled(format!("Threat:{}", proc.total_threat_score), Style::default().fg(threat_color)),
                    Span::raw("  "),
                    Span::styled(if proc.is_suspicious { "SUSPICIOUS" } else { "OK" }, Style::default().fg(threat_color)),
                ]))
            })
            .collect();
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Process Network Tree").border_style(Style::default().fg(Color::White)));
        frame.render_widget(list, area);
    }

    fn render_application_list(&mut self, frame: &mut Frame, area: Rect) {
        let terminated = &self.terminated_pids;
        let connections: Vec<&ConnectionItem> = self.connections.iter()
            .filter(|i| !terminated.contains(&i.connection.pid))
            .collect();
        // Group by process
        use std::collections::HashMap;
        let mut proc_map: HashMap<u32, (String, Vec<&ConnectionItem>)> = HashMap::new();
        for item in &connections {
            let conn = &item.connection;
            if conn.pid == 0 { continue; }
            let entry = proc_map.entry(conn.pid).or_insert_with(|| (conn.process_name.clone(), Vec::new()));
            entry.1.push(item);
        }
        let mut apps: Vec<(u32, String, usize, u8)> = proc_map.into_iter()
            .map(|(pid, (name, conns))| {
                let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
                (pid, name, conns.len(), max_threat)
            })
            .collect();
        apps.sort_by(|a, b| {
            match self.sort_by {
                SortBy::Name => a.1.cmp(&b.1),
                SortBy::Threat => b.3.cmp(&a.3),
                SortBy::Connections => b.2.cmp(&a.2),
                SortBy::PID => a.0.cmp(&b.0),
            }
        });
        if !self.sort_ascending {
            apps.reverse();
        }
        let rows: Vec<Row> = apps.iter()
            .skip(self.scroll_offsets[self.selected_tab as usize])
            .take(area.height as usize - 2)
            .enumerate()
            .map(|(i, (pid, name, conns, threat))| {
                let threat_color = match *threat {
                    0..=25 => GREEN,
                    26..=49 => YELLOW,
                    50..=74 => Color::Rgb(255, 165, 0),
                    75..=89 => Color::Rgb(255, 100, 100),
                    _ => RED,
                };
                let selected = self.selected_connection == Some(self.scroll_offsets[self.selected_tab as usize] + i);
                let style = if selected {
                    Style::default().fg(Color::White).bg(Color::Black).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(GRAY)
                };
                Row::new(vec![
                    Cell::from(format!("{}", if selected { ">" } else { " " })),
                    Cell::from(name.clone()),
                    Cell::from(pid.to_string()),
                    Cell::from(conns.to_string()),
                    Cell::from(threat.to_string()).style(Style::default().fg(threat_color)),
                ]).style(style)
            })
            .collect();
        let header = Row::new(vec![
            Cell::from(" ").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Process").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("PID").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Conns").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Threat").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
        ]);
        let table = Table::new(rows, [
            Constraint::Length(2),
            Constraint::Length(25),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Length(10),
        ])
        .header(header)
        .block(Block::default()
            .borders(Borders::ALL)
            .title("Application List")
            .border_style(Style::default().fg(Color::White)))
        .column_spacing(1);
        frame.render_widget(table, area);
    }

    fn render_graph(&mut self, frame: &mut Frame, area: Rect) {
        let terminated = &self.terminated_pids;
        let connections: Vec<&ConnectionItem> = self.connections.iter()
            .filter(|i| !terminated.contains(&i.connection.pid))
            .collect();
        if connections.is_empty() {
            let empty = Paragraph::new("No connections captured yet. Press 'r' to recenter graph layout.")
                .alignment(Alignment::Center)
                .block(Block::default().borders(Borders::ALL).title("Connection Graph").border_style(Style::default().fg(Color::White)));
            frame.render_widget(empty, area);
            return;
        }
        // Build graph layout
        let mut listener_map: std::collections::HashMap<(std::net::IpAddr, u16), u32> = std::collections::HashMap::new();
        for item in &connections {
            let conn = &item.connection;
            if conn.state == ConnectionState::Listen && conn.pid != 0 {
                listener_map.entry((conn.src_ip, conn.src_port)).or_insert(conn.pid);
            }
        }
        let mut nodes: Vec<(String, String, u8, usize, Option<u32>, bool, i32, i32)> = Vec::new();
        let mut node_ids: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut edges: Vec<(String, String)> = Vec::new();
        // Create process nodes
        for item in &connections {
            let conn = &item.connection;
            if conn.pid == 0 { continue; }
            let id = format!("proc_{}", conn.pid);
            if !node_ids.contains_key(&id) {
                node_ids.insert(id.clone(), nodes.len());
                nodes.push((id.clone(), conn.process_name.clone(), conn.threat_score, 1, Some(conn.pid), true, 0, 0));
            } else {
                let idx = node_ids[&id];
                nodes[idx].3 += 1;
                nodes[idx].2 = nodes[idx].2.max(conn.threat_score);
            }
        }
        // Create edges
        for item in &connections {
            let conn = &item.connection;
            if conn.pid == 0 { continue; }
            if let Some(listener_pid) = listener_map.get(&(conn.dst_ip, conn.dst_port)) {
                let from_id = format!("proc_{}", conn.pid);
                if from_id != format!("proc_{}", listener_pid) {
                    edges.push((from_id, format!("proc_{}", listener_pid)));
                }
            }
        }
        // Layout: grid with guaranteed separation
        let n = nodes.len();
        if n == 0 { return; }
        let cols = ((n as f64).sqrt().ceil() as i32).max(1);
        let rows = ((n as i32 + cols - 1) / cols).max(1);
        let cell_w = 400;
        let cell_h = 220;
        for (i, node) in nodes.iter_mut().enumerate() {
            let row = i / cols as usize;
            let col = i % cols as usize;
            node.6 = (col as i32 - cols as i32 / 2) * cell_w;
            node.7 = (row as i32 - rows as i32 / 2) * cell_h;
        }
        // Render ASCII-based graph with box drawing characters
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(Span::styled("Connection Graph - Process → Connected Process", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        lines.push(Line::from(Span::styled("Press 'r' to recenter • 'n/t/c/p' sort • 's' toggle sort • Click/↑↓ to select", Style::default().fg(GRAY))));
        lines.push(Line::from(""));

        // Create a grid-based ASCII visualization
        // Map node positions to grid cells for visual rendering
        let grid_cols = cols as usize;
        let grid_rows = rows as usize;
        
        // Build a map from node position to node index for rendering
        let mut pos_map: std::collections::HashMap<(usize, usize), &Vec<(String, String, u8, usize, Option<u32>, bool, i32, i32)>> = std::collections::HashMap::new();
        for (i, node) in nodes.iter().enumerate() {
            let row = i / grid_cols;
            let col = i % grid_cols;
            pos_map.insert((row, col), &nodes);
        }

        // Draw the grid with connections
        for row in 0..grid_rows {
            let mut line_parts: Vec<Span> = Vec::new();
            for col in 0..grid_cols {
                if let Some(nodes_at_pos) = pos_map.get(&(row, col)) {
                    for node in *nodes_at_pos {
                        let label = if node.1.len() > 18 { format!("{}...", &node.1[..15]) } else { node.1.clone() };
                        let threat_color = match node.2 {
                            0..=25 => GREEN,
                            26..=49 => YELLOW,
                            50..=74 => Color::Rgb(255, 165, 0),
                            75..=89 => Color::Rgb(255, 100, 100),
                            _ => RED,
                        };
                        let box_chars = if col == 0 { "╭── " } else if col == grid_cols - 1 { " ╮" } else { " │ " };
                        line_parts.push(Span::styled(format!("{}", box_chars), Style::default().fg(GRAY)));
                        line_parts.push(Span::styled(format!("{:^18}", label), Style::default().fg(WHITE).add_modifier(Modifier::BOLD)));
                        if col == grid_cols - 1 {
                            line_parts.push(Span::styled(" ╮", Style::default().fg(GRAY)));
                        }
                    }
                } else {
                    let empty_width = if col == 0 { 4 } else if col == grid_cols - 1 { 4 } else { 3 };
                    line_parts.push(Span::styled(" ".repeat(empty_width), Style::default().fg(GRAY)));
                }
            }
            if !line_parts.is_empty() {
                lines.push(Line::from(line_parts));
            }

            // Draw vertical connections between rows
            if row < grid_rows - 1 {
                let mut conn_line: Vec<Span> = Vec::new();
                for col in 0..grid_cols {
                    let has_node_here = pos_map.get(&(row, col)).is_some();
                    let has_node_below = pos_map.get(&(row + 1, col)).is_some();
                    if has_node_here && has_node_below {
                        conn_line.push(Span::styled(" │ ", Style::default().fg(Color::Rgb(100, 200, 255))));
                        conn_line.push(Span::styled("                  ", Style::default().fg(GRAY)));
                    } else if has_node_here {
                        conn_line.push(Span::styled(" │ ", Style::default().fg(Color::Rgb(100, 200, 255))));
                        conn_line.push(Span::styled("                  ", Style::default().fg(GRAY)));
                    } else {
                        conn_line.push(Span::styled("                    ", Style::default().fg(GRAY)));
                    }
                }
                lines.push(Line::from(conn_line));
            }
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Nodes:", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        for node in &nodes {
            let threat_color = match node.2 {
                0..=25 => GREEN,
                26..=49 => YELLOW,
                50..=74 => Color::Rgb(255, 165, 0),
                75..=89 => Color::Rgb(255, 100, 100),
                _ => RED,
            };
            let label = if node.1.len() > 25 { format!("{}...", &node.1[..22]) } else { node.1.clone() };
            lines.push(Line::from(vec![
                Span::styled(format!("  {} ", label), Style::default().fg(WHITE)),
                Span::styled(format!("PID:{:?} Threat:{} Conns:{}", node.4.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string()), node.2, node.3), Style::default().fg(threat_color)),
            ]));
        }
        let text = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title("Connection Graph").border_style(Style::default().fg(Color::White)));
        frame.render_widget(text, area);
    }

    fn render_alerts(&mut self, frame: &mut Frame, area: Rect) {
        let mut sorted_alerts: Vec<AlertEntry> = self.alerts.clone();
        sorted_alerts.sort_by(|a, b| {
            b.threat_score.cmp(&a.threat_score)
                .then_with(|| b.timestamp.cmp(&a.timestamp))
                .then_with(|| a.pid.cmp(&b.pid))
                .then_with(|| a.process_name.cmp(&b.process_name))
        });
        let rows: Vec<Row> = sorted_alerts.iter()
            .filter(|a| !a.dismissed)
            .skip(self.scroll_offsets[self.selected_tab as usize])
            .take(area.height as usize - 2)
            .enumerate()
            .map(|(i, alert)| {
                let threat_color = if alert.threat_score >= 75 { RED } else { YELLOW };
                let selected = self.selected_alert == Some(self.scroll_offsets[self.selected_tab as usize] + i);
                let style = if selected {
                    Style::default().fg(Color::White).bg(Color::Black).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(GRAY)
                };
                Row::new(vec![
                    Cell::from(format!("{}", if selected { ">" } else { " " })),
                    Cell::from(alert.timestamp.clone()),
                    Cell::from(alert.process_name.clone()),
                    Cell::from(format!("{}", alert.pid)),
                    Cell::from(alert.dst_ip.clone()),
                    Cell::from(alert.dst_port.to_string()),
                    Cell::from(alert.threat_score.to_string()).style(Style::default().fg(threat_color)),
                ]).style(style)
            })
            .collect();
        let header = Row::new(vec![
            Cell::from(" ").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Time").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Process").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("PID").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Dest IP").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Port").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
            Cell::from("Score").style(Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
        ]);
        let table = Table::new(rows, [
            Constraint::Length(2),
            Constraint::Length(12),
            Constraint::Length(25),
            Constraint::Length(8),
            Constraint::Length(18),
            Constraint::Length(8),
            Constraint::Length(8),
        ])
        .header(header)
        .block(Block::default()
            .borders(Borders::ALL)
            .title("Threat Alerts")
            .border_style(Style::default().fg(Color::White)))
        .column_spacing(1);
        frame.render_widget(table, area);
    }

    fn render_statistics(&self, frame: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(6), Constraint::Min(10)])
            .split(area);
        self.render_stat_cards(frame, chunks[0]);
        // Threat distribution
        use std::collections::HashMap;
        let mut counts: HashMap<ThreatLevel, usize> = HashMap::new();
        for item in &self.connections {
            *counts.entry(item.threat_level).or_insert(0) += 1;
        }
        let total = self.connections.len().max(1) as f64;
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(Span::styled("Threat Distribution", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        for level in [ThreatLevel::Safe, ThreatLevel::Low, ThreatLevel::Medium, ThreatLevel::High, ThreatLevel::Critical] {
            let count = counts.get(&level).unwrap_or(&0);
            let pct = *count as f64 / total * 100.0;
            let color = level.color();
            lines.push(Line::from(vec![
                Span::styled(format!("{}: ", level.label()), Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{} ({:.1}%)", count, pct), Style::default().fg(WHITE)),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Protocol Distribution", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        let mut proto_counts: HashMap<String, usize> = HashMap::new();
        for item in &self.connections {
            let proto = format!("{:?}", item.connection.protocol);
            *proto_counts.entry(proto).or_insert(0) += 1;
        }
        let mut protos: Vec<(String, usize)> = proto_counts.into_iter().collect();
        protos.sort_by(|a, b| {
            let a_prio = if a.0 == "Tcp" { 0 } else if a.0 == "Udp" { 1 } else { 2 };
            let b_prio = if b.0 == "Tcp" { 0 } else if b.0 == "Udp" { 1 } else { 2 };
            a_prio.cmp(&b_prio).then_with(|| a.0.cmp(&b.0))
        });
        for (proto, count) in protos {
            let pct = count as f64 / total * 100.0;
            lines.push(Line::from(vec![
                Span::styled(format!("{}: ", proto), Style::default().fg(GRAY)),
                Span::styled(format!("{} ({:.1}%)", count, pct), Style::default().fg(WHITE)),
            ]));
        }
        let paragraph = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title("Statistics").border_style(Style::default().fg(Color::White)));
        frame.render_widget(paragraph, chunks[1]);
    }

    fn render_audit(&self, frame: &mut Frame, area: Rect) {
        let text = vec![
            Line::from(Span::styled("Security Audit", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from(Span::styled("Run 'nodesec audit run' from CLI to perform a static security audit.", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("Audit checks (27 total):", Style::default().fg(GRAY).add_modifier(Modifier::BOLD))),
            Line::from(Span::styled("  Linux: Firewall, SSH root login, SSH password auth, Auto-updates", Style::default().fg(GRAY))),
            Line::from(Span::styled("  macOS: Firewall, FileVault, Remote Login, Auto-updates", Style::default().fg(GRAY))),
            Line::from(Span::styled("  Windows: Firewall profiles, BitLocker, Remote Desktop, Defender, Driver signing", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("Compliance: ISO27001, HIPAA, PCI-DSS", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("Output formats: Text, JSON, CSV", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("Report location: ~/Desktop/nodesec-{platform}-{timestamp}/", Style::default().fg(GRAY))),
        ];
        let paragraph = Paragraph::new(Text::from(text))
            .block(Block::default().borders(Borders::ALL).title("Audit").border_style(Style::default().fg(Color::White)));
        frame.render_widget(paragraph, area);
    }

    fn render_reports(&self, frame: &mut Frame, area: Rect) {
        let text = vec![
            Line::from(Span::styled("Reports", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from(Span::styled("Report naming: nodesec-{platform}-{YYYY-MM-DD}-{HH-MM-SS-AM/PM}/", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("Formats: Text (.txt), JSON (.json), CSV (.csv)", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("Export location: ~/Desktop/nodesec Reports/", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("No reports generated yet. Run an audit or network scan to create reports.", Style::default().fg(GRAY))),
        ];
        let paragraph = Paragraph::new(Text::from(text))
            .block(Block::default().borders(Borders::ALL).title("Reports").border_style(Style::default().fg(Color::White)));
        frame.render_widget(paragraph, area);
    }

    fn render_devices(&self, frame: &mut Frame, area: Rect) {
        let text = vec![
            Line::from(Span::styled("Connected Devices", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from(Span::styled("USB/Bluetooth device tracking:", Style::default().fg(GRAY).add_modifier(Modifier::BOLD))),
            Line::from(Span::styled("  macOS: system_profiler / ioreg", Style::default().fg(GRAY))),
            Line::from(Span::styled("  Linux: lsusb / bluetoothctl", Style::default().fg(GRAY))),
            Line::from(Span::styled("  Windows: PowerShell Get-PnpDevice", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("VM/Dongle detection: All three platforms via DMI/sysctl/registry", Style::default().fg(GRAY))),
            Line::from(""),
            Line::from(Span::styled("No devices currently connected.", Style::default().fg(GRAY))),
        ];
        let paragraph = Paragraph::new(Text::from(text))
            .block(Block::default().borders(Borders::ALL).title("Devices").border_style(Style::default().fg(Color::White)));
        frame.render_widget(paragraph, area);
    }

    fn render_settings(&mut self, frame: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(6),
                Constraint::Length(10),
                Constraint::Length(10),
                Constraint::Min(10),
                Constraint::Length(10),
            ])
            .split(area);
        // Scan configuration
        let mut scan_lines: Vec<Line> = Vec::new();
        scan_lines.push(Line::from(Span::styled("Scan Configuration", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        scan_lines.push(Line::from(vec![
            Span::styled("Scan Interval: ", Style::default().fg(GRAY)),
            Span::styled(format!("{}s", self.scan_settings.scan_interval_seconds), Style::default().fg(WHITE)),
        ]));
        scan_lines.push(Line::from(vec![
            Span::styled("Max Connections: ", Style::default().fg(GRAY)),
            Span::styled(self.scan_settings.max_connections.to_string(), Style::default().fg(WHITE)),
        ]));
        scan_lines.push(Line::from(vec![
            Span::styled("Retention: ", Style::default().fg(GRAY)),
            Span::styled(format!("{}s", self.scan_settings.retention_seconds), Style::default().fg(WHITE)),
        ]));
        scan_lines.push(Line::from(vec![
            Span::styled("Threat Threshold: ", Style::default().fg(GRAY)),
            Span::styled(self.scan_settings.threat_threshold.to_string(), Style::default().fg(WHITE)),
        ]));
        scan_lines.push(Line::from(vec![
            Span::styled("Auto Refresh: ", Style::default().fg(GRAY)),
            Span::styled(if self.scan_settings.auto_refresh { "On" } else { "Off" }, Style::default().fg(GREEN)),
        ]));
        let config_panel = Paragraph::new(Text::from(scan_lines))
            .block(Block::default().borders(Borders::ALL).title("Scan Settings").border_style(Style::default().fg(Color::White)));
        frame.render_widget(config_panel, chunks[0]);
        // Ignore rules
        let mut ignore_lines: Vec<Line> = Vec::new();
        ignore_lines.push(Line::from(Span::styled("Ignore Rules", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        if self.scan_settings.ignore_rules.is_empty() {
            ignore_lines.push(Line::from(Span::styled("  No ignore rules configured.", Style::default().fg(GRAY))));
        } else {
            for rule in &self.scan_settings.ignore_rules {
                ignore_lines.push(Line::from(vec![
                    Span::styled(format!("  {} ", rule.description), Style::default().fg(WHITE)),
                    Span::styled(format!("({})", rule.created), Style::default().fg(GRAY)),
                ]));
            }
        }
        ignore_lines.push(Line::from(""));
        ignore_lines.push(Line::from(vec![
            Span::styled("Keys: ", Style::default().fg(GRAY)),
            Span::styled("'i' = Add ignore rule for selected connection", Style::default().fg(WHITE)),
        ]));
        let ignore_panel = Paragraph::new(Text::from(ignore_lines))
            .block(Block::default().borders(Borders::ALL).title("Ignore Rules").border_style(Style::default().fg(Color::White)));
        frame.render_widget(ignore_panel, chunks[1]);
        // Action log
        let mut log_lines: Vec<Line> = Vec::new();
        log_lines.push(Line::from(Span::styled("Action Log", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))));
        for entry in self.action_log.iter().take(10) {
            let color = if entry.success { GREEN } else { RED };
            log_lines.push(Line::from(vec![
                Span::styled(&entry.timestamp, Style::default().fg(GRAY)),
                Span::raw(" "),
                Span::styled(&entry.action, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Span::raw(" "),
                Span::styled(&entry.process_name, Style::default().fg(WHITE)),
                Span::raw(" "),
                Span::styled(&entry.details, Style::default().fg(GRAY)),
            ]));
        }
        if self.action_log.is_empty() {
            log_lines.push(Line::from(Span::styled("  No actions logged.", Style::default().fg(GRAY))));
        }
        let log_panel = Paragraph::new(Text::from(log_lines))
            .block(Block::default().borders(Borders::ALL).title("Action Log").border_style(Style::default().fg(Color::White)));
        frame.render_widget(log_panel, chunks[2]);
        // Platform info
        let hostname = std::process::Command::new("hostname")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or_else(|| "unknown".to_string())
            .trim()
            .to_string();
        let username = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "unknown".to_string());
        let platform_lines = vec![
            Line::from(vec![Span::styled("Platform: ", Style::default().fg(GRAY)), Span::styled(format!("{} {}", std::env::consts::OS, std::env::consts::ARCH), Style::default().fg(WHITE))]),
            Line::from(vec![Span::styled("Hostname: ", Style::default().fg(GRAY)), Span::styled(hostname, Style::default().fg(WHITE))]),
            Line::from(vec![Span::styled("Username: ", Style::default().fg(GRAY)), Span::styled(username, Style::default().fg(WHITE))]),
        ];
        let platform_panel = Paragraph::new(Text::from(platform_lines))
            .block(Block::default().borders(Borders::ALL).title("Platform Info").border_style(Style::default().fg(Color::White)));
        frame.render_widget(platform_panel, chunks[3]);
        // Key bindings
        let key_lines = vec![
            Line::from(Span::styled("Key Bindings", Style::default().fg(ORANGE).add_modifier(Modifier::BOLD))),
            Line::from(vec![Span::styled("1-0: Switch tabs   ", Style::default().fg(GRAY)), Span::styled("-: Settings", Style::default().fg(GRAY))]),
            Line::from(vec![Span::styled("Tab/Shift+Tab: Next/Prev tab   ", Style::default().fg(GRAY)), Span::styled("Space: Toggle details", Style::default().fg(GRAY))]),
            Line::from(vec![Span::styled("↑/↓: Scroll   ", Style::default().fg(GRAY)), Span::styled("PgUp/PgDn: Page scroll", Style::default().fg(GRAY))]),
            Line::from(vec![Span::styled("d: Terminate   ", Style::default().fg(GRAY)), Span::styled("b: Block IP   ", Style::default().fg(GRAY)), Span::styled("p: Block Port", Style::default().fg(GRAY))]),
            Line::from(vec![Span::styled("a: Allow Port   ", Style::default().fg(GRAY)), Span::styled("i: Add ignore rule   ", Style::default().fg(GRAY)), Span::styled("c: Copy PID", Style::default().fg(GRAY))]),
            Line::from(vec![Span::styled("n/t/c/p: Sort by Name/Threat/Conns/PID   ", Style::default().fg(GRAY)), Span::styled("s: Toggle sort order", Style::default().fg(GRAY))]),
            Line::from(vec![Span::styled("r: Recenter graph   ", Style::default().fg(GRAY)), Span::styled("q: Quit", Style::default().fg(GRAY))]),
        ];
        let key_panel = Paragraph::new(Text::from(key_lines))
            .block(Block::default().borders(Borders::ALL).title("Key Bindings").border_style(Style::default().fg(Color::White)));
        frame.render_widget(key_panel, chunks[4]);
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        let footer = Paragraph::new(
            Line::from(vec![
                Span::styled("Tab/Shift+Tab: Switch tabs  ", Style::default().fg(GRAY)),
                Span::styled("1-0: Jump to tab  ", Style::default().fg(GRAY)),
                Span::styled("↑/↓/PgUp/PgDn: Scroll  ", Style::default().fg(GRAY)),
                Span::styled("Space: Toggle details  ", Style::default().fg(GRAY)),
                Span::styled("n/t/c/p: Sort Name/Threat/Conns/PID  ", Style::default().fg(GRAY)),
                Span::styled("s: Toggle sort  ", Style::default().fg(GRAY)),
                Span::styled("d: Terminate  b: Block IP  p: Block Port  a: Allow Port  ", Style::default().fg(GRAY)),
                Span::styled("i: Ignore Rule  c: Copy PID  ", Style::default().fg(GRAY)),
                Span::styled("r: Recenter Graph  q: Quit", Style::default().fg(GRAY)),
            ])
        )
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(GRAY)));
        frame.render_widget(footer, area);
    }
}

pub async fn run_net_tui(_interface: Option<String>, interval: u64) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout_handle = stdout();
    execute!(
        stdout_handle,
        EnterAlternateScreen,
        EnableMouseCapture,
        crossterm::event::EnableMouseCapture
    )?;
    let backend = CrosstermBackend::new(stdout_handle);
    let mut terminal = Terminal::new(backend)?;
    let platform = Platform::detect();
    let monitor: Box<dyn NetworkMonitor> = match platform {
        Platform::Linux => Box::new(LinuxNetworkMonitor::new()),
        Platform::MacOS => Box::new(MacOSNetworkMonitor::new()),
        Platform::Windows => Box::new(WindowsNetworkMonitor::new()),
        Platform::Unknown => Box::new(LinuxNetworkMonitor::new()),
    };
    let monitor = Arc::new(Mutex::new(monitor));
    let (tx, rx) = mpsc::channel(1000);
    {
        let mut m = monitor.lock().await;
        let _ = m.start().await;
    }
    let monitor_clone = monitor.clone();
    let tx_clone = tx.clone();
    tokio::spawn(async move {
        let mut interval_timer = tokio::time::interval(Duration::from_secs(interval));
        loop {
            interval_timer.tick().await;
            {
                let mut m = monitor_clone.lock().await;
                if let Err(e) = m.scan_once().await {
                    let _ = tx_clone.send(NetworkConnection {
                        timestamp: 0,
                        pid: 0,
                        src_ip: "0.0.0.0".parse().unwrap(),
                        dst_ip: "0.0.0.0".parse().unwrap(),
                        src_port: 0,
                        dst_port: 0,
                        protocol: NetworkProtocol::Tcp,
                        state: ConnectionState::Established,
                        process_name: format!("SCAN_ERROR: {}", e),
                        process_path: None,
                        command_line: None,
                        user: None,
                        threat_score: 0,
                        is_suspicious: false,
                    }).await;
                }
            }
            let events = {
                let m = monitor_clone.lock().await;
                m.drain_events().await
            };
            for event in events {
                if tx_clone.send(event).await.is_err() {
                    break;
                }
            }
        }
    });
    let mut app = App::new(rx, platform).await;
    let result = app.run(&mut terminal).await;
    {
        let mut m = monitor.lock().await;
        let _ = m.stop().await;
    }
    let mut stdout_handle = std::io::stdout();
    let _ = execute!(stdout_handle,
        crossterm::terminal::LeaveAlternateScreen,
        crossterm::event::DisableMouseCapture
    );
    use std::io::Write;
    let _ = stdout_handle.write_all(b"\x1b[?1006l\x1b[?1000l\x1b[?1003l");
    let _ = stdout_handle.flush();
    drop(terminal);
    disable_raw_mode()?;
    result
}

fn main() -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(run_net_tui(None, 2))
}

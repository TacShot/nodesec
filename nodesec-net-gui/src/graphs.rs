//! Graph tab - Connection graph visualization with inter-process communication
//!
//! Shows processes as cells and connections as lines. Edges between processes
//! indicate inter-process communication (one process connecting to another's
//! listening port). Edge color reflects threat score.

use egui::{Color32, Pos2, RichText, Stroke, Vec2, Align2, FontId, FontFamily};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::state::FilterSettings;
use nodesec_core::models::{ConnectionState, NetworkConnection};

use crate::App;

/// Connection graph node for inter-process communication visualization
#[derive(Debug, Clone)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub color: Color32,
    pub threat_score: u8,
    pub connections: usize,
    pub pid: Option<u32>,
    pub process_name: String,
    pub interface: Option<String>,
    pub is_process: bool,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
}

/// Connection graph edge between two nodes
#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub color: Color32,
    pub thickness: f32,
}

/// Connection graph with force-directed layout
pub struct ConnectionGraph {
    pub nodes: HashMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub selected_node: Option<String>,
}

impl ConnectionGraph {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: Vec::new(),
            selected_node: None,
        }
    }

    /// Update the graph from a list of connection items.
    /// Builds process nodes and host nodes, plus edges between them.
    /// Also creates inter-process edges when a process connects to another's
    /// listening port.
    pub fn update(&mut self, connections: &[crate::state::ConnectionItem]) {
        self.nodes.clear();
        self.edges.clear();

        // Build listener map: (local_ip, local_port) → process node id (from LISTEN connections)
        let mut listener_map: HashMap<(IpAddr, u16), String> = HashMap::new();
        for item in connections {
            let conn = &item.connection;
            if conn.state == ConnectionState::Listen && conn.pid != 0 {
                let key = (conn.src_ip, conn.src_port);
                let proc_id = format!("proc_{}", conn.pid);
                listener_map.entry(key).or_insert(proc_id);
            }
        }

        // Group connections by process to create process nodes
        let mut process_conns: HashMap<u32, (String, Vec<crate::state::ConnectionItem>)> = HashMap::new();
        for item in connections {
            let conn = &item.connection;
            if conn.pid == 0 {
                continue;
            }
            let entry = process_conns.entry(conn.pid).or_insert_with(|| {
                (conn.process_name.clone(), Vec::new())
            });
            entry.1.push(item.clone());
        }

        // Create process nodes
        for (pid, (proc_name, conns)) in &process_conns {
            let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
            let is_suspicious = conns.iter().any(|c| c.connection.is_suspicious);
            let color = if is_suspicious {
                if max_threat > 75 { Color32::RED } else { Color32::from_rgb(255, 165, 0) }
            } else {
                Color32::from_rgb(0, 200, 100)
            };

            self.nodes.insert(
                format!("proc_{}", pid),
                GraphNode {
                    id: format!("proc_{}", pid),
                    label: proc_name.clone(),
                    color,
                    threat_score: max_threat,
                    connections: conns.len(),
                    pid: Some(*pid),
                    process_name: proc_name.clone(),
                    interface: Some("Process".to_string()),
                    is_process: true,
                    remote_ip: None,
                    remote_port: None,
                },
            );
        }

        // Group by remote host to create host nodes
        let mut remote_hosts: HashMap<String, (IpAddr, u16, Vec<crate::state::ConnectionItem>)> = HashMap::new();
        for item in connections {
            let conn = &item.connection;
            let key = format!("{}:{}", conn.dst_ip, conn.dst_port);
            remote_hosts.entry(key).or_insert_with(|| (conn.dst_ip, conn.dst_port, Vec::new()))
                .2.push(item.clone());
        }

        // Create host nodes and edges from processes to hosts
        for (key, (ip, port, conns)) in &remote_hosts {
            let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
            let is_suspicious = conns.iter().any(|c| c.connection.is_suspicious);
            let color = if is_suspicious {
                if max_threat > 75 { Color32::RED } else { Color32::from_rgb(255, 165, 0) }
            } else {
                Color32::from_rgb(100, 150, 255)
            };

            let host_id = format!("host_{}", key);
            self.nodes.insert(
                host_id.clone(),
                GraphNode {
                    id: host_id.clone(),
                    label: format!("{}:{}", ip, port),
                    color,
                    threat_score: max_threat,
                    connections: conns.len(),
                    pid: None,
                    process_name: String::new(),
                    interface: Some("Network".to_string()),
                    is_process: false,
                    remote_ip: Some(ip.to_string()),
                    remote_port: Some(*port),
                },
            );

            // Edge from each process to this host
            for conn in conns {
                if conn.connection.pid == 0 {
                    continue;
                }
                let proc_id = format!("proc_{}", conn.connection.pid);
                let edge_color = if conn.connection.threat_score >= 75 { Color32::RED }
                    else if conn.connection.threat_score >= 50 { Color32::from_rgb(255, 165, 0) }
                    else if conn.connection.threat_score >= 25 { Color32::YELLOW }
                    else { Color32::from_rgb(100, 100, 100) };

                self.edges.push(GraphEdge {
                    from: proc_id,
                    to: host_id.clone(),
                    color: edge_color,
                    thickness: 1.5,
                });
            }
        }

        // Create inter-process communication edges
        // When a process connects to a local address:port that another process listens on,
        // draw a direct edge between the two process nodes (colored by threat score)
        for item in connections {
            let conn = &item.connection;
            if conn.state != ConnectionState::Established {
                continue;
            }
            if conn.pid == 0 {
                continue;
            }
            if let Some(listener_proc_id) = listener_map.get(&(conn.dst_ip, conn.dst_port)) {
                let from_proc_id = format!("proc_{}", conn.pid);
                if from_proc_id == *listener_proc_id {
                    continue; // No self-loops
                }
                if self.nodes.contains_key(listener_proc_id) && self.nodes.contains_key(&from_proc_id) {
                    let edge_color = if conn.threat_score >= 75 { Color32::RED }
                        else if conn.threat_score >= 50 { Color32::from_rgb(255, 165, 0) }
                        else if conn.threat_score >= 25 { Color32::YELLOW }
                        else { Color32::from_rgb(100, 200, 255) };
                    self.edges.push(GraphEdge {
                        from: from_proc_id,
                        to: listener_proc_id.clone(),
                        color: edge_color,
                        thickness: 2.0,
                    });
                }
            }
        }
    }

    pub fn render(&mut self, ui: &mut egui::Ui, rect: egui::Rect) {
        // Minimal render stub - actual rendering done in App::render_graph
        let _ = rect;
    }

    pub fn get_selected(&self) -> Option<&GraphNode> {
        self.selected_node.as_ref().and_then(|id| self.nodes.get(id))
    }
}

impl App {
    pub fn render_graph(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Connection Graph").color(crate::ORANGE).strong());
        ui.separator();
        ui.add_space(4.0);

        ui.label(RichText::new("Cells = processes/hosts • Lines = connections • Edge color = threat score • Inter-process edges = direct process communication").color(crate::GRAY).size(11.0));
        ui.separator();

        let terminated = self.monitor_state.terminated_pids.lock().unwrap().clone();
        let connections: Vec<crate::state::ConnectionItem> = self
            .monitor_state
            .connections
            .lock()
            .unwrap()
            .iter()
            .filter(|item| self.filter.matches(item) && !terminated.contains(&item.connection.pid))
            .cloned()
            .collect();

        if connections.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("No connections captured yet. Click \"Start Monitoring\" or \"Refresh Now\" to begin capturing connections.").color(crate::GRAY));
            });
            return;
        }

        // Update the graph
        self.graph.update(&connections);

        // Render using egui painter
        let available = ui.available_rect_before_wrap();
        let cell_width = 200.0;
        let cell_height = 90.0;
        let cell_spacing = 20.0;
        let num_nodes = self.graph.nodes.len();
        let total_width = num_nodes as f32 * (cell_width + cell_spacing);
        let start_x = available.min.x;
        let center_y = available.top() + cell_height / 2.0;

        // Handle pan input
        let mut offset = self.graph_offset;
        if ui.input(|i| i.pointer.button_down(egui::PointerButton::Secondary)) {
            let drag_delta = ui.input(|i| i.pointer.delta());
            if drag_delta.length_sq() > 0.0 {
                offset += drag_delta;
                self.graph_offset = offset;
            }
        }

        // Draw edges first (so they appear behind cells)
        let node_list: Vec<(&String, &GraphNode)> = self.graph.nodes.iter().collect();
        for edge in &self.graph.edges {
            let from_node = self.graph.nodes.get(&edge.from);
            let to_node = self.graph.nodes.get(&edge.to);
            if let (Some(f), Some(t)) = (from_node, to_node) {
                let f_idx = node_list.iter().position(|(id, _)| **id == edge.from).unwrap_or(0);
                let t_idx = node_list.iter().position(|(id, _)| **id == edge.to).unwrap_or(0);
                let f_pos = Pos2::new(
                    start_x + f_idx as f32 * (cell_width + cell_spacing) + cell_width / 2.0 + offset.x,
                    center_y + offset.y,
                );
                let t_pos = Pos2::new(
                    start_x + t_idx as f32 * (cell_width + cell_spacing) + cell_width / 2.0 + offset.x,
                    center_y + offset.y,
                );
                ui.painter().line_segment(
                    [f_pos, t_pos],
                    Stroke::new(edge.thickness, edge.color),
                );
            }
        }

        // Draw nodes
        let mut x = cell_spacing;
        let x_offset = available.min.x + offset.x;
        for (i, (node_id, node)) in node_list.iter().enumerate() {
            let cell_rect = egui::Rect::from_min_size(
                Pos2::new(x_offset + x, center_y - cell_height / 2.0),
                Vec2::new(cell_width, cell_height),
            );

            // Draw connecting line from previous cell to this cell
            if i > 0 {
                let prev_right = Pos2::new(x_offset + x - cell_spacing / 2.0, center_y);
                let this_left = Pos2::new(x_offset + x, center_y);
                ui.painter().line_segment(
                    [prev_right, this_left],
                    Stroke::new(2.0, Color32::from_rgb(100, 100, 100)),
                );
            }

            // Cell frame
            let is_selected = self.details_selected_node.as_deref() == Some(node_id.as_str());
            let stroke_color = if is_selected { crate::WHITE } else { node.color };

            ui.painter().rect_filled(cell_rect, 8.0, Color32::from_rgb(40, 40, 40));
            ui.painter().rect_stroke(cell_rect, 8.0, Stroke::new(2.0, stroke_color));

            // Node text
            let cx = x_offset + x + cell_width / 2.0;
            let cy = center_y;

            // Name
            ui.painter().text(
                Pos2::new(cx, cy - 15.0),
                Align2::CENTER_CENTER,
                &node.label,
                FontId::new(12.0, FontFamily::Proportional),
                crate::WHITE,
            );

            // Type / PID
            let type_text = if let Some(pid) = node.pid {
                format!("PID: {} • {}", pid, if node.is_process { "Process" } else { "Host" })
            } else {
                "Host".to_string()
            };
            ui.painter().text(
                Pos2::new(cx, cy + 5.0),
                Align2::CENTER_CENTER,
                &type_text,
                FontId::new(10.0, FontFamily::Proportional),
                crate::GRAY,
            );

            // Connections count
            ui.painter().text(
                Pos2::new(cx, cy + 20.0),
                Align2::CENTER_CENTER,
                &format!("{} conns", node.connections),
                FontId::new(10.0, FontFamily::Proportional),
                Color32::ORANGE,
            );

            // Threat score
            ui.painter().text(
                Pos2::new(cx, cy + 35.0),
                Align2::CENTER_CENTER,
                &format!("Threat: {}", node.threat_score),
                FontId::new(10.0, FontFamily::Proportional),
                node.color,
            );

            // Clickable cell
            let response = ui.interact(
                cell_rect,
                ui.id().with(format!("graph_node_{}", node_id)),
                egui::Sense::click(),
            );
            if response.clicked() {
                self.details_selected_node = Some(node_id.to_string());
                self.details_selected_tab = crate::Tab::Graph;
            }

            x += cell_width + cell_spacing;
        }

        // Set minimum scrollable size
        ui.set_min_size(egui::vec2(total_width + cell_spacing * 2.0, cell_height + 40.0));
    }
}

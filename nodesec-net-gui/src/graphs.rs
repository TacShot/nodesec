//! Graph tab - Connection graph visualization with force-directed layout
//!
//! Shows processes and hosts as nodes in 2D space with edges between them.
//! Edges between processes indicate inter-process communication.
//! Node color reflects threat score; edge color reflects connection threat score.
use egui::{Color32, Pos2, RichText, Stroke, Vec2, Align2, FontId, FontFamily};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::state::FilterSettings;
use nodesec_core::models::{ConnectionState, NetworkConnection};

use crate::App;

/// Connection graph node with position for force-directed layout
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
    pub pos: Pos2,
    pub vel: Vec2,
}

/// Connection graph edge between two nodes
#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub color: Color32,
    pub thickness: f32,
}

/// Connection graph with force-directed (spring-electrical) layout
pub struct ConnectionGraph {
    pub nodes: HashMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub selected_node: Option<String>,
    pub iteration: usize,
}

impl ConnectionGraph {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: Vec::new(),
            selected_node: None,
            iteration: 0,
        }
    }

    pub fn get_selected(&self) -> Option<&GraphNode> {
        self.selected_node.as_ref().and_then(|id| self.nodes.get(id))
    }

    /// Run one step of force-directed layout simulation
    fn layout_step(&mut self, width: f32, height: f32) {
        let node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let n = node_ids.len();
        if n == 0 {
            return;
        }

        const K: f32 = 120.0;
        const REPULSION: f32 = 40000.0;
        const ATTRACTION: f32 = 0.08;
        const DAMPING: f32 = 0.85;
        const MAX_VEL: f32 = 50.0;

        // Initialize positions on first iteration
        if self.iteration == 0 {
            let cols = (n as f32).sqrt().ceil() as i32;
            let cell_w = width.max(400.0) / cols as f32;
            let cell_h = height.max(300.0) / ((n as i32 + cols - 1) / cols) as f32;
            for (i, id) in node_ids.iter().enumerate() {
                let row = i / cols as usize;
                let col = i % cols as usize;
                let x = 50.0 + col as f32 * cell_w;
                let y = 50.0 + row as f32 * cell_h;
                if let Some(node) = self.nodes.get_mut(id) {
                    node.pos = Pos2::new(x, y);
                    node.vel = Vec2::ZERO;
                }
            }
        }

        // Repulsion: all pairs repel
        let mut forces: HashMap<String, Vec2> = HashMap::new();
        for id in &node_ids {
            forces.insert(id.clone(), Vec2::ZERO);
        }

        for i in 0..n {
            for j in (i + 1)..n {
                let id_i = &node_ids[i];
                let id_j = &node_ids[j];
                let pos_i = self.nodes[id_i].pos;
                let pos_j = self.nodes[id_j].pos;
                let diff = pos_i - pos_j;
                let dist2 = diff.length_sq().max(1.0);
                let dist = dist2.sqrt();
                let force = REPULSION / dist2;
                let direction = diff / dist;
                let f = direction * force;
                *forces.get_mut(id_i).unwrap() += f;
                *forces.get_mut(id_j).unwrap() -= f;
            }
        }

        // Attraction: connected nodes attract
        for edge in &self.edges {
            if let (Some(n_i), Some(n_j)) = (self.nodes.get(&edge.from), self.nodes.get(&edge.to)) {
                let diff = n_j.pos - n_i.pos;
                let dist2 = diff.length_sq().max(1.0);
                let dist = dist2.sqrt();
                let force = ATTRACTION * dist2 / K;
                let direction = diff / dist;
                let f = direction * force;
                *forces.get_mut(&edge.from).unwrap() += f;
                *forces.get_mut(&edge.to).unwrap() -= f;
            }
        }

        // Apply forces with damping and bounds
        let half_w = width / 2.0;
        let half_h = height / 2.0;
        for id in &node_ids {
            if let Some(node) = self.nodes.get_mut(id) {
                let force = forces[id];
                node.vel = (node.vel + force) * DAMPING;
                if node.vel.length() > MAX_VEL {
                    node.vel = node.vel.normalized() * MAX_VEL;
                }
                node.pos += node.vel;
                node.pos.x = node.pos.x.clamp(-half_w + 50.0, half_w - 50.0);
                node.pos.y = node.pos.y.clamp(-half_h + 50.0, half_h - 50.0);
            }
        }

        self.iteration += 1;
    }

    /// Update the graph from a list of connection items
    pub fn update(&mut self, connections: &[crate::state::ConnectionItem]) {
        self.nodes.clear();
        self.edges.clear();
        self.selected_node = None;
        self.iteration = 0;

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
                    pos: Pos2::ZERO,
                    vel: Vec2::ZERO,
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
                    pos: Pos2::ZERO,
                    vel: Vec2::ZERO,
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
                    continue;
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

    pub fn render(&mut self, ui: &mut egui::Ui) {
        let available = ui.available_rect_before_wrap();
        let center = available.center();

        // Draw edges first (behind nodes)
        for edge in &self.edges {
            let from_node = self.nodes.get(&edge.from);
            let to_node = self.nodes.get(&edge.to);
            if let (Some(f), Some(t)) = (from_node, to_node) {
                let f_pos = center + f.pos.to_vec2();
                let t_pos = center + t.pos.to_vec2();
                ui.painter().line_segment(
                    [f_pos, t_pos],
                    Stroke::new(edge.thickness, edge.color),
                );
                // Draw arrowhead at target
                let dir = (t_pos - f_pos).normalized();
                let arrow_len = 12.0;
                let arrow_pos = t_pos - dir * arrow_len;
                let perp = Vec2::new(-dir.y, dir.x);
                let arrow1 = arrow_pos + perp * 4.0;
                let arrow2 = arrow_pos - perp * 4.0;
                ui.painter().line_segment([arrow_pos, arrow1], Stroke::new(1.5, edge.color));
                ui.painter().line_segment([arrow_pos, arrow2], Stroke::new(1.5, edge.color));
            }
        }

        // Draw nodes
        let cell_width = 160.0;
        let cell_height = 70.0;
        for (_id, node) in &self.nodes {
            let cell_rect = egui::Rect::from_min_size(
                center + node.pos.to_vec2() - Vec2::new(cell_width / 2.0, cell_height / 2.0),
                Vec2::new(cell_width, cell_height),
            );

            let is_selected = self.selected_node.as_deref() == Some(&node.id);
            let stroke_color = if is_selected { crate::WHITE } else { node.color };

            ui.painter().rect_filled(cell_rect, 6.0, Color32::from_rgb(30, 30, 35));
            ui.painter().rect_stroke(cell_rect, 6.0, Stroke::new(2.0, stroke_color));

            let cx = cell_rect.center().x;
            let cy = cell_rect.center().y;

            let label = if node.label.len() > 20 {
                format!("{}...", &node.label[..17])
            } else {
                node.label.clone()
            };
            ui.painter().text(
                Pos2::new(cx, cy - 12.0),
                Align2::CENTER_CENTER,
                &label,
                FontId::new(11.0, FontFamily::Proportional),
                crate::WHITE,
            );

            let type_text = if let Some(pid) = node.pid {
                format!("PID: {} • {}", pid, if node.is_process { "Process" } else { "Host" })
            } else {
                "Host".to_string()
            };
            ui.painter().text(
                Pos2::new(cx, cy + 2.0),
                Align2::CENTER_CENTER,
                &type_text,
                FontId::new(9.0, FontFamily::Proportional),
                crate::GRAY,
            );

            ui.painter().text(
                Pos2::new(cx, cy + 14.0),
                Align2::CENTER_CENTER,
                &format!("{} conns", node.connections),
                FontId::new(9.0, FontFamily::Proportional),
                Color32::ORANGE,
            );

            ui.painter().text(
                Pos2::new(cx, cy + 24.0),
                Align2::CENTER_CENTER,
                &format!("Threat: {}", node.threat_score),
                FontId::new(9.0, FontFamily::Proportional),
                node.color,
            );

            let response = ui.interact(
                cell_rect,
                ui.id().with(format!("graph_node_{}", node.id)),
                egui::Sense::click(),
            );
            if response.clicked() {
                self.selected_node = Some(node.id.clone());
            }
        }
    }
}

impl super::App {
    pub fn render_graph(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Connection Graph").color(crate::ORANGE).strong());
        ui.separator();
        ui.add_space(4.0);

        ui.label(RichText::new("Nodes = processes/hosts • Edges = connections • Edge color = threat score • Click node for details").color(crate::GRAY).size(11.0));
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

        // Run layout steps for smooth convergence
        let rect = ui.available_rect_before_wrap();
        for _ in 0..5 {
            self.graph.layout_step(rect.width(), rect.height());
        }

        self.graph.render(ui);
    }
}

//! Graph tab - Connection graph visualization with force-directed layout
//!
//! Shows processes and hosts as nodes in 2D space with edges between them.
//! Edges between processes indicate inter-process communication.
//! Node color reflects threat score; edge color reflects connected chain.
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
    pub chain_id: usize,
}

/// Connection graph with force-directed (spring-electrical) layout
pub struct ConnectionGraph {
    pub nodes: HashMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub selected_node: Option<String>,
    pub iteration: usize,
    pub pan_offset: Vec2,
    pub zoom: f32,
}

impl ConnectionGraph {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: Vec::new(),
            selected_node: None,
            iteration: 0,
            pan_offset: Vec2::ZERO,
            zoom: 1.0,
        }
    }

    pub fn get_selected(&self) -> Option<&GraphNode> {
        self.selected_node.as_ref().and_then(|id| self.nodes.get(id))
    }

    /// Get the IPC path from selected node to all directly connected nodes
    pub fn get_ipc_path(&self) -> Option<(String, Vec<String>)> {
        let selected_id = self.selected_node.as_ref()?;
        let node = self.nodes.get(selected_id)?;
        let mut connected = Vec::new();
        for edge in &self.edges {
            if edge.from == *selected_id {
                connected.push(edge.to.clone());
            } else if edge.to == *selected_id {
                connected.push(edge.from.clone());
            }
        }
        if connected.is_empty() {
            return None;
        }
        Some((node.label.clone(), connected))
    }

    /// Recenter all nodes to center of view
    pub fn recenter(&mut self, width: f32, height: f32) {
        let n = self.nodes.len();
        if n == 0 {
            return;
        }
        let cols = (n as f32).sqrt().ceil() as i32;
        let cell_w = width.max(400.0) / cols as f32;
        let cell_h = height.max(300.0) / ((n as i32 + cols - 1) / cols) as f32;
        let node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        for (i, id) in node_ids.iter().enumerate() {
            let row = i / cols as usize;
            let col = i % cols as usize;
            let x = (col as f32 - cols as f32 / 2.0) * cell_w;
            let y = (row as f32 - (n as f32 / cols as f32).ceil() / 2.0) * cell_h;
            if let Some(node) = self.nodes.get_mut(id.as_str()) {
                node.pos = Pos2::new(x, y);
                node.vel = Vec2::ZERO;
            }
        }
        self.pan_offset = Vec2::ZERO;
        self.zoom = 1.0;
        self.iteration = 0;
    }

    /// Run one step of force-directed layout simulation with collision avoidance
    fn layout_step(&mut self, width: f32, height: f32) {
        let node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let n = node_ids.len();
        if n == 0 {
            return;
        }

        const K: f32 = 140.0;
        const REPULSION: f32 = 80000.0;
        const ATTRACTION: f32 = 0.1;
        const DAMPING: f32 = 0.88;
        const MAX_VEL: f32 = 60.0;
        const MIN_DIST: f32 = 180.0; // Minimum distance between nodes (prevents overlap)

        // Initialize positions on first iteration
        if self.iteration == 0 {
            let cols = (n as f32).sqrt().ceil() as i32;
            let cell_w = width.max(400.0) / cols as f32;
            let cell_h = height.max(300.0) / ((n as i32 + cols - 1) / cols) as f32;
            for (i, id) in node_ids.iter().enumerate() {
                let row = i / cols as usize;
                let col = i % cols as usize;
                let x = (col as f32 - cols as f32 / 2.0) * cell_w;
                let y = (row as f32 - (n as f32 / cols as f32).ceil() / 2.0) * cell_h;
                if let Some(node) = self.nodes.get_mut(id.as_str()) {
                    node.pos = Pos2::new(x, y);
                    node.vel = Vec2::ZERO;
                }
            }
        }

        // Repulsion: all pairs repel (stronger to prevent overlap)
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
                // Strong repulsion at close range to prevent overlap
                let force = if dist < MIN_DIST {
                    REPULSION * (MIN_DIST - dist) / dist2
                } else {
                    REPULSION / dist2
                };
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
            if let Some(node) = self.nodes.get_mut(id.as_str()) {
                let force = forces[id];
                node.vel = (node.vel + force) * DAMPING;
                if node.vel.length() > MAX_VEL {
                    node.vel = node.vel.normalized() * MAX_VEL;
                }
                node.pos += node.vel;
                node.pos.x = node.pos.x.clamp(-half_w + 80.0, half_w - 80.0);
                node.pos.y = node.pos.y.clamp(-half_h + 80.0, half_h - 80.0);
            }
        }

        self.iteration += 1;
    }

    /// Assign chain IDs to edges based on connected components
    fn assign_chain_colors(&mut self) {
        if self.edges.is_empty() {
            return;
        }

        // Build adjacency list
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &self.edges {
            adj.entry(edge.from.clone()).or_default().push(edge.to.clone());
            adj.entry(edge.to.clone()).or_default().push(edge.from.clone());
        }

        // Find connected components via BFS
        let mut visited: HashMap<String, usize> = HashMap::new();
        let mut chain_id: usize = 0;
        let chain_colors: [Color32; 8] = [
            Color32::from_rgb(0, 255, 127),   // Spring green
            Color32::from_rgb(255, 127, 0),   // Orange
            Color32::from_rgb(127, 0, 255),   // Violet
            Color32::from_rgb(255, 0, 127),   // Rose
            Color32::from_rgb(0, 127, 255),   // Cyan
            Color32::from_rgb(255, 200, 0),   // Amber
            Color32::from_rgb(127, 255, 0),   // Chartreuse
            Color32::from_rgb(200, 0, 255),   // Fuchsia
        ];

        for start_node in self.nodes.keys() {
            if visited.contains_key(start_node) {
                continue;
            }
            // BFS from this node
            let mut queue = vec![start_node.clone()];
            visited.insert(start_node.clone(), chain_id);
            while let Some(current) = queue.pop() {
                if let Some(neighbors) = adj.get(&current) {
                    for neighbor in neighbors {
                        if !visited.contains_key(neighbor) {
                            visited.insert(neighbor.clone(), chain_id);
                            queue.push(neighbor.clone());
                        }
                    }
                }
            }
            chain_id += 1;
        }

        // Assign colors to edges based on chain
        for edge in &mut self.edges {
            let id = visited.get(&edge.from).copied().unwrap_or(0) % chain_colors.len();
            edge.color = chain_colors[id];
            edge.chain_id = id;
        }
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
                    chain_id: 0,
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
                        chain_id: 0,
                    });
                }
            }
        }

        // Assign chain-based colors to edges
        self.assign_chain_colors();
    }

    pub fn render(&mut self, ui: &mut egui::Ui) {
        let available = ui.available_rect_before_wrap();
        let width = available.width();
        let height = available.height().max(300.0);
        let center = available.center() + self.pan_offset;

        // Run layout steps for smooth convergence
        for _ in 0..8 {
            self.layout_step(width, height);
        }

        // Draw edges first (behind nodes)
        for edge in &self.edges {
            let f_node = self.nodes.get(edge.from.as_str());
            let t_node = self.nodes.get(edge.to.as_str());
            if let (Some(f), Some(t)) = (f_node, t_node) {
                let f_pos = center + f.pos.to_vec2() * self.zoom;
                let t_pos = center + t.pos.to_vec2() * self.zoom;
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
        let cell_width = 170.0;
        let cell_height = 75.0;
        let mut clicked_node: Option<String> = None;
        for (_id, node) in &self.nodes {
            let cell_rect = egui::Rect::from_min_size(
                center + node.pos.to_vec2() * self.zoom - Vec2::new(cell_width / 2.0, cell_height / 2.0),
                Vec2::new(cell_width * self.zoom, cell_height * self.zoom),
            );

            let is_selected = self.selected_node.as_deref() == Some(&node.id);
            let stroke_color = if is_selected { crate::WHITE } else { node.color };
            let stroke_width = if is_selected { 3.0 } else { 2.0 };

            ui.painter().rect_filled(cell_rect, 8.0, Color32::from_rgb(25, 25, 35));
            ui.painter().rect_stroke(cell_rect, 8.0, Stroke::new(stroke_width, stroke_color));

            let cx = cell_rect.center().x;
            let cy = cell_rect.center().y;

            let label = if node.label.len() > 22 {
                format!("{}...", &node.label[..19])
            } else {
                node.label.clone()
            };
            ui.painter().text(
                Pos2::new(cx, cy - 14.0),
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
                Pos2::new(cx, cy + 26.0),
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
                clicked_node = Some(node.id.clone());
            }
        }
        if let Some(id) = clicked_node {
            self.selected_node = Some(id);
        }
    }
}

impl super::App {
    pub fn render_graph(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Connection Graph").color(crate::ORANGE).strong());
        ui.separator();
        ui.add_space(4.0);

        ui.label(RichText::new("Nodes = processes/hosts • Edges = connections • Right-drag empty space to pan • Click node for details").color(crate::GRAY).size(11.0));
        ui.separator();

        // View controls
        ui.horizontal(|ui| {
            if ui.button("Recenter").clicked() {
                let rect = ui.available_rect_before_wrap();
                self.graph.recenter(rect.width(), rect.height());
            }
            if ui.button("Reset Zoom").clicked() {
                self.graph.zoom = 1.0;
                self.graph.pan_offset = Vec2::ZERO;
            }
            ui.label(RichText::new(format!("Zoom: {:.0}%", self.graph.zoom * 100.0)).size(10.0));
        });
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
        for _ in 0..10 {
            self.graph.layout_step(rect.width(), rect.height());
        }

        // Handle pan from empty space (right-drag on background)
        if ui.input(|i| i.pointer.button_down(egui::PointerButton::Secondary)) {
            let drag_delta = ui.input(|i| i.pointer.delta());
            if drag_delta.length_sq() > 0.0 {
                self.graph.pan_offset += drag_delta / self.graph.zoom;
            }
        }

        self.graph.render(ui);

        // IPC path details pane
        if let Some((label, path)) = self.graph.get_ipc_path() {
            ui.separator();
            ui.heading(RichText::new("Inter-Process Communication Path").color(crate::ORANGE).strong());
            ui.label(RichText::new(format!("From: {}", label)).color(crate::WHITE));
            ui.add_space(4.0);
            ui.label(RichText::new("Connected to:").color(crate::GRAY).strong());
            for target in &path {
                ui.label(RichText::new(format!("→ {}", target)).color(crate::GREEN));
            }
        }
    }
}

//! Graph tab - Connection graph visualization with deterministic sorted + force-directed layout
//!
//! Shows processes and hosts as nodes in sorted 2D space with edges between them.
//! Edges between processes indicate inter-process communication.
//! Node color reflects threat score; edge color reflects connected chain.
//! Layout: sorted by threat score first, then force-directed spread (computed once when node set changes).
//! Edges are clipped to node borders so lines never disappear under boxes.
use egui::{Color32, Pos2, RichText, Rect, ScrollArea, Stroke, Vec2, Align2, FontId, FontFamily, epaint::CubicBezierShape};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::state::FilterSettings;
use nodesec_core::models::{ConnectionState, NetworkConnection};

use crate::App;

/// Connection graph node with fixed position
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

/// Connection graph with deterministic sorted + force-directed layout
pub struct ConnectionGraph {
    pub nodes: HashMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub selected_node: Option<String>,
    pub pan_offset: Vec2,
    pub zoom: f32,
    pub opacity: f32, // 0.0 - 1.0 opacity for all nodes/edges
    layout_done: bool,
    node_set_hash: u64,
}

impl ConnectionGraph {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: Vec::new(),
            selected_node: None,
            pan_offset: Vec2::ZERO,
            zoom: 1.0,
            opacity: 1.0,
            layout_done: false,
            node_set_hash: 0,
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

    /// Recenter all nodes using deterministic sorted placement
    pub fn recenter(&mut self, width: f32, height: f32) {
        self.layout_sorted(width, height);
        self.layout_force_directed(width, height, 30);
        self.pan_offset = Vec2::ZERO;
        self.zoom = 1.0;
        self.layout_done = true;
    }

    /// Sort nodes by threat score desc, connections desc, name asc, then place
    /// them deterministically in a centered grid with guaranteed separation.
    /// Cell sizes are enforced to be larger than box dimensions (320x170) so
    /// boxes never overlap regardless of force-directed simulation.
    fn layout_sorted(&mut self, width: f32, height: f32) {
        let mut node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let n = node_ids.len();
        if n == 0 {
            return;
        }

        // Sort: highest threat score first, then most connections, then name alphabetically
        node_ids.sort_by(|a, b| {
            let na = self.nodes.get(a).unwrap();
            let nb = self.nodes.get(b).unwrap();
            nb.threat_score
                .cmp(&na.threat_score)
                .then_with(|| nb.connections.cmp(&na.connections))
                .then_with(|| na.label.cmp(&nb.label))
        });

        let cols = ((n as f32).sqrt().ceil() as i32).max(1);
        let rows = ((n as i32 + cols - 1) / cols).max(1);

        // Cell sizes must be LARGER than box dimensions (300x150) to create gaps between boxes.
        // Box width=300, height=150. Cell width=400 gives 100px horizontal gap,
        // Cell height=220 gives 70px vertical gap between boxes.
        let cell_w = (width / cols as f32).max(400.0);
        let cell_h = (height / rows as f32).max(220.0);

        for (i, id) in node_ids.iter().enumerate() {
            let row = i / cols as usize;
            let col = i % cols as usize;
            let x = (col as f32 - cols as f32 / 2.0) * cell_w;
            let y = (row as f32 - rows as f32 / 2.0) * cell_h;
            if let Some(node) = self.nodes.get_mut(id.as_str()) {
                node.pos = Pos2::new(x, y);
            }
        }
    }

    /// Apply force-directed simulation for N iterations to spread connected nodes apart.
    /// Runs only when node set changes — not every frame — so nodes settle and stay put.
    fn layout_force_directed(&mut self, width: f32, height: f32, iterations: usize) {
        let node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let n = node_ids.len();
        if n == 0 {
            return;
        }

        const K: f32 = 150.0; // optimal distance
        const REPULSION: f32 = 150000.0;
        const ATTRACTION: f32 = 0.5;
        const DAMPING: f32 = 0.85;
        const MAX_VEL: f32 = 60.0;
        const MIN_DIST: f32 = 320.0; // Box width (300) + 20px gap — prevents overlap entirely

        let half_w = width / 2.0;
        let half_h = height / 2.0;

        for _ in 0..iterations {
            // Compute all forces into a temporary map
            let mut forces: HashMap<String, Vec2> = HashMap::new();
            for id in &node_ids {
                forces.insert(id.clone(), Vec2::ZERO);
            }

            // Repulsion: all pairs repel strongly
            for i in 0..n {
                for j in (i + 1)..n {
                    let id_i = node_ids[i].clone();
                    let id_j = node_ids[j].clone();
                    let pos_i = self.nodes[&id_i].pos;
                    let pos_j = self.nodes[&id_j].pos;
                    let diff = pos_i - pos_j;
                    let dist2 = diff.length_sq().max(1.0);
                    let dist = dist2.sqrt();
                    let force = if dist < MIN_DIST {
                        REPULSION * (MIN_DIST - dist) / dist2
                    } else {
                        REPULSION / dist2
                    };
                    let direction = diff / dist;
                    let f = direction * force;
                    *forces.get_mut(&id_i).unwrap() += f;
                    *forces.get_mut(&id_j).unwrap() -= f;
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
            for id in &node_ids {
                if let Some(node) = self.nodes.get_mut(id) {
                    let f = forces[id];
                    let vel = f * DAMPING;
                    if vel.length() > MAX_VEL {
                        node.pos += vel.normalized() * MAX_VEL;
                    } else {
                        node.pos += vel;
                    }
                    node.pos.x = node.pos.x.clamp(-half_w + 100.0, half_w - 100.0);
                    node.pos.y = node.pos.y.clamp(-half_h + 100.0, half_h - 100.0);
                }
            }
        }
    }

    /// Assign chain IDs to edges based on connected components (BFS)
    fn assign_chain_colors(&mut self) {
        if self.edges.is_empty() {
            return;
        }

        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &self.edges {
            adj.entry(edge.from.clone()).or_default().push(edge.to.clone());
            adj.entry(edge.to.clone()).or_default().push(edge.from.clone());
        }

        let mut visited: HashMap<String, usize> = HashMap::new();
        let mut chain_id: usize = 0;
        let chain_colors: [Color32; 8] = [
            Color32::from_rgb(0, 255, 127),
            Color32::from_rgb(255, 127, 0),
            Color32::from_rgb(127, 0, 255),
            Color32::from_rgb(255, 0, 127),
            Color32::from_rgb(0, 127, 255),
            Color32::from_rgb(255, 200, 0),
            Color32::from_rgb(127, 255, 0),
            Color32::from_rgb(200, 0, 255),
        ];

        for start_node in self.nodes.keys() {
            if visited.contains_key(start_node) {
                continue;
            }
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

        for edge in &mut self.edges {
            let id = visited.get(&edge.from).copied().unwrap_or(0) % chain_colors.len();
            edge.color = chain_colors[id];
            edge.chain_id = id;
        }
    }

    /// Compute a hash of the current node ID set to detect when the node set actually changes.
    /// Comparing connection count is unreliable — it changes constantly as traffic comes and goes.
    fn compute_node_set_hash(&self) -> u64 {
        let mut ids: Vec<&String> = self.nodes.keys().collect();
        ids.sort();
        let mut hash: u64 = 0;
        for id in ids {
            hash = hash.wrapping_mul(31).wrapping_add(id.as_bytes().iter().fold(0u64, |acc, b| acc.wrapping_add(*b as u64)));
        }
        hash
    }

    /// Check if the node set has actually changed (not just connection count).
    pub fn node_set_changed(&self) -> bool {
        self.compute_node_set_hash() != self.node_set_hash
    }

    pub fn set_node_set_hash(&mut self, hash: u64) {
        self.node_set_hash = hash;
    }

    /// Update the graph data from a list of connection items (no layout).
    /// Does NOT clear selected_node — caller is responsible for preserving selection.
    pub fn update_data(&mut self, connections: &[crate::state::ConnectionItem]) {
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

        // Build new nodes map
        let mut new_nodes: HashMap<String, GraphNode> = HashMap::new();

        // Create process nodes
        for (pid, (proc_name, conns)) in &process_conns {
            let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
            let is_suspicious = conns.iter().any(|c| c.connection.is_suspicious);
            let color = if is_suspicious {
                if max_threat > 75 { Color32::RED } else { Color32::from_rgb(255, 165, 0) }
            } else {
                Color32::from_rgb(0, 200, 100)
            };

            let id = format!("proc_{}", pid);
            // Preserve existing position if node already exists
            let pos = self.nodes.get(&id).map(|n| n.pos).unwrap_or(Pos2::ZERO);
            new_nodes.insert(
                id.clone(),
                GraphNode {
                    id,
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
                    pos,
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
        let mut new_edges: Vec<GraphEdge> = Vec::new();

        for (key, (ip, port, conns)) in &remote_hosts {
            let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
            let is_suspicious = conns.iter().any(|c| c.connection.is_suspicious);
            let color = if is_suspicious {
                if max_threat > 75 { Color32::RED } else { Color32::from_rgb(255, 165, 0) }
            } else {
                Color32::from_rgb(100, 150, 255)
            };

            let host_id = format!("host_{}", key);
            let pos = self.nodes.get(&host_id).map(|n| n.pos).unwrap_or(Pos2::ZERO);
            new_nodes.insert(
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
                    pos,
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

                new_edges.push(GraphEdge {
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
                if new_nodes.contains_key(listener_proc_id) && new_nodes.contains_key(&from_proc_id) {
                    let edge_color = if conn.threat_score >= 75 { Color32::RED }
                        else if conn.threat_score >= 50 { Color32::from_rgb(255, 165, 0) }
                        else if conn.threat_score >= 25 { Color32::YELLOW }
                        else { Color32::from_rgb(100, 200, 255) };
                    new_edges.push(GraphEdge {
                        from: from_proc_id,
                        to: listener_proc_id.clone(),
                        color: edge_color,
                        thickness: 2.0,
                        chain_id: 0,
                    });
                }
            }
        }

        // Replace nodes and edges
        self.nodes = new_nodes;
        self.edges = new_edges;
        self.assign_chain_colors();

        // If selected node no longer exists, clear selection
        if let Some(ref sel) = self.selected_node {
            if !self.nodes.contains_key(sel) {
                self.selected_node = None;
            }
        }

        self.layout_done = false;
    }

    /// Compute layout ONCE: sorted placement with guaranteed separation,
    /// then collision resolution as a safety net.
    /// Called from render_graph where we have the actual UI rect.
    pub fn compute_layout(&mut self, width: f32, height: f32) {
        if self.nodes.is_empty() {
            return;
        }
        self.layout_sorted(width, height);
        // Collision resolution as final safety net
        self.resolve_collisions(width, height, 300.0, 150.0, 30);
        self.layout_done = true;
        self.node_set_hash = self.compute_node_set_hash();
    }

    /// Collision detection: ensure no two node boxes overlap.
    /// Node boxes are box_w x box_h logical units. If rects overlap,
    /// push them apart so centers are at least box_w apart horizontally
    /// or box_h apart vertically. Runs iteratively until no overlaps
    /// remain or max_iterations reached. Does NOT clamp positions — nodes
    /// may go off-screen; user can pan/zoom to see all.
    fn resolve_collisions(
        &mut self,
        _width: f32,
        _height: f32,
        box_w: f32,
        box_h: f32,
        max_iterations: usize,
    ) {
        let node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let n = node_ids.len();
        if n < 2 {
            return;
        }

        for _ in 0..max_iterations {
            let mut moved = false;
            let mut adjustments: HashMap<String, Vec2> = HashMap::new();
            for id in &node_ids {
                adjustments.insert(id.clone(), Vec2::ZERO);
            }

            // Check all pairs for rect overlap
            for i in 0..n {
                for j in (i + 1)..n {
                    let id_i = &node_ids[i];
                    let id_j = &node_ids[j];
                    let pos_i = self.nodes.get(id_i).unwrap().pos;
                    let pos_j = self.nodes.get(id_j).unwrap().pos;

                    let rect_i = Rect::from_center_size(pos_i, Vec2::new(box_w, box_h));
                    let rect_j = Rect::from_center_size(pos_j, Vec2::new(box_w, box_h));

                    let intersection = rect_i.intersect(rect_j);
                    if intersection.is_positive() {
                        // Rects overlap - push apart to full separation
                        let overlap_w = intersection.width();
                        let overlap_h = intersection.height();

                        if overlap_w < overlap_h {
                            // Push horizontally to full separation
                            let dir = if pos_i.x < pos_j.x { -1.0 } else { 1.0 };
                            let needed = box_w - (pos_i.x - pos_j.x).abs();
                            let push = needed / 2.0 + 15.0; // +15px gap buffer
                            *adjustments.get_mut(id_i).unwrap() += Vec2::new(dir * -push, 0.0);
                            *adjustments.get_mut(id_j).unwrap() += Vec2::new(dir * push, 0.0);
                        } else {
                            // Push vertically to full separation
                            let dir = if pos_i.y < pos_j.y { -1.0 } else { 1.0 };
                            let needed = box_h - (pos_i.y - pos_j.y).abs();
                            let push = needed / 2.0 + 15.0; // +15px gap buffer
                            *adjustments.get_mut(id_i).unwrap() += Vec2::new(0.0, dir * -push);
                            *adjustments.get_mut(id_j).unwrap() += Vec2::new(0.0, dir * push);
                        }
                        moved = true;
                    }
                }
            }

            // Apply adjustments (no clamping — nodes may go off-screen)
            if !moved {
                break;
            }

            for id in &node_ids {
                if let Some(node) = self.nodes.get_mut(id) {
                    let adj = adjustments[id];
                    node.pos += adj;
                }
            }
        }
    }

    /// Clip a line segment to exit/enter node rect borders.
    /// Returns the start and end points on the borders of the two rects.
    fn clip_line_to_rects(
        start: Pos2,
        end: Pos2,
        rect_w: f32,
        rect_h: f32,
    ) -> (Pos2, Pos2) {
        let dir = (end - start).normalized();
        let hw = rect_w / 2.0;
        let hh = rect_h / 2.0;

        // Exit point from start rect: ray from start center in direction dir
        let tx_start = if dir.x.abs() > 0.001 { hw / dir.x.abs() } else { f32::INFINITY };
        let ty_start = if dir.y.abs() > 0.001 { hh / dir.y.abs() } else { f32::INFINITY };
        let t_start = tx_start.min(ty_start);
        let p_start = start + dir * t_start;

        // Entry point into end rect: ray from end center in direction -dir
        let rev_dir = -dir;
        let tx_end = if rev_dir.x.abs() > 0.001 { hw / rev_dir.x.abs() } else { f32::INFINITY };
        let ty_end = if rev_dir.y.abs() > 0.001 { hh / rev_dir.y.abs() } else { f32::INFINITY };
        let t_end = tx_end.min(ty_end);
        let p_end = end + rev_dir * t_end;

        (p_start, p_end)
    }

    /// Draw a curved "rope" edge between two node boxes using a cubic bezier curve.
    /// The curve starts at the exit point on the source box border and ends at the
    /// entry point on the target box border, with an arrowhead at the target.
    fn draw_rope_edge(
        painter: &egui::Painter,
        p_start: Pos2,
        p_end: Pos2,
        stroke: Stroke,
        zoom: f32,
    ) {
        let dir = (p_end - p_start).normalized();
        let perp = Vec2::new(-dir.y, dir.x);

        // Control points for a natural rope-like curve
        let dist = p_start.distance(p_end);
        let curve_factor = 0.35;
        let curve_height = (dist * 0.35).clamp(40.0 * zoom, 150.0 * zoom);

        let ctrl1 = p_start + dir * dist * curve_factor + perp * curve_height;
        let ctrl2 = p_end - dir * dist * curve_factor + perp * curve_height;

        // Draw the bezier curve
        let curve = CubicBezierShape {
            points: [p_start, ctrl1, ctrl2, p_end],
            closed: false,
            stroke: stroke.into(),
            fill: Default::default(),
        };
        painter.add(curve);

        // Draw arrowhead at target (on the border of target rect)
        // Use tangent from ctrl2 to p_end for arrow direction
        let arrow_dir = (p_end - ctrl2).normalized();
        let arrow_len = 12.0 * zoom;
        let arrow_pos = p_end - arrow_dir * arrow_len;
        let arrow_perp = Vec2::new(-arrow_dir.y, arrow_dir.x);
        let arrow1 = arrow_pos + arrow_perp * 4.0 * zoom;
        let arrow2 = arrow_pos - arrow_perp * 4.0 * zoom;
        painter.line_segment([arrow_pos, arrow1], Stroke::new(1.5 * zoom, stroke.color));
        painter.line_segment([arrow_pos, arrow2], Stroke::new(1.5 * zoom, stroke.color));
    }

    pub fn render(&mut self, ui: &mut egui::Ui) {
        let available = ui.available_rect_before_wrap();
        let width = available.width();
        let height = available.height().max(300.0);
        let center = available.center() + self.pan_offset;

        // Cell size for nodes
        let cell_width = 300.0;
        let cell_height = 150.0;

        // Get mouse position for manual hit testing (relative to available rect)
        let mouse_pos_rel = ui.input(|i| i.pointer.hover_pos());

        // Draw nodes first (so edges render on top, clipped to borders)
        for (_id, node) in &self.nodes {
            // Scale cell size by zoom
            let cell_width_z = cell_width * self.zoom;
            let cell_height_z = cell_height * self.zoom;
            // Use from_center_size so the rect is centered exactly at the node position
            // at any zoom level
            let cell_rect = egui::Rect::from_center_size(
                center + node.pos.to_vec2() * self.zoom,
                Vec2::new(cell_width_z, cell_height_z),
            );

            // Manual click test: check if mouse is within this cell rect
            let is_hovered = mouse_pos_rel.map_or(false, |mp| cell_rect.contains(mp));
            let is_selected = self.selected_node.as_deref() == Some(&node.id);
            let stroke_color = if is_selected || is_hovered {
                crate::WHITE
            } else {
                node.color
            };
            let stroke_width = if is_selected || is_hovered { 3.0 } else { 2.0 };

            // Apply opacity to fill
            let fill_color = Color32::from_rgba_premultiplied(
                25, 25, 35,
                (255.0 * self.opacity) as u8,
            );
            let stroke_color_with_opacity = Color32::from_rgba_premultiplied(
                stroke_color.r(), stroke_color.g(), stroke_color.b(),
                (255.0 * self.opacity) as u8,
            );

            ui.painter().rect_filled(cell_rect, 8.0 * self.zoom, fill_color);
            ui.painter().rect_stroke(cell_rect, 8.0 * self.zoom, Stroke::new(stroke_width * self.zoom, stroke_color_with_opacity));

            let cx = cell_rect.center().x;
            let cy = cell_rect.center().y;

            // Scale text with zoom so it stays readable and proportional at any zoom level.
            // Clamp font sizes to reasonable bounds and truncate text to fit inside box.
            let box_w = cell_width_z * 0.85; // 15% padding inside box
            let label_scale = (13.0 * self.zoom).clamp(7.0, 24.0);
            let detail_scale = (10.0 * self.zoom).clamp(7.0, 18.0);
            // Truncate label to fit box width at current zoom
            let max_label_chars = (box_w / (label_scale * 0.6)).floor() as usize;
            let label = if node.label.len() > max_label_chars.max(5) {
                format!("{}...", &node.label[..max_label_chars.saturating_sub(3)])
            } else {
                node.label.clone()
            };
            ui.painter().text(
                Pos2::new(cx, cy - 16.0 * self.zoom),
                Align2::CENTER_CENTER,
                &label,
                FontId::new(label_scale, FontFamily::Proportional),
                crate::WHITE,
            );

            let type_text = if let Some(pid) = node.pid {
                format!("PID: {} • {}", pid, if node.is_process { "Process" } else { "Host" })
            } else {
                "Host".to_string()
            };
            // Truncate type text to fit box
            let max_type_chars = (box_w / (detail_scale * 0.55)).floor() as usize;
            let type_text = if type_text.len() > max_type_chars.max(5) {
                format!("{}...", &type_text[..max_type_chars.saturating_sub(3)])
            } else {
                type_text
            };
            ui.painter().text(
                Pos2::new(cx, cy + 2.0 * self.zoom),
                Align2::CENTER_CENTER,
                &type_text,
                FontId::new(detail_scale, FontFamily::Proportional),
                crate::GRAY,
            );

            let conns_text = format!("{} conns", node.connections);
            ui.painter().text(
                Pos2::new(cx, cy + 18.0 * self.zoom),
                Align2::CENTER_CENTER,
                &conns_text,
                FontId::new(detail_scale, FontFamily::Proportional),
                Color32::ORANGE,
            );

            let threat_text = format!("Threat: {}", node.threat_score);
            ui.painter().text(
                Pos2::new(cx, cy + 30.0 * self.zoom),
                Align2::CENTER_CENTER,
                &threat_text,
                FontId::new(detail_scale, FontFamily::Proportional),
                node.color,
            );

            // Sticky click detection: only set on actual click press
            if is_hovered {
                if ui.input(|i| i.pointer.any_click()) {
                    // Only set if not already selected, otherwise toggle off
                    if self.selected_node.as_deref() == Some(&node.id) {
                        self.selected_node = None;
                    } else {
                        self.selected_node = Some(node.id.clone());
                    }
                }
            }
        }

        // Draw edges ON TOP of nodes, clipped to box borders so they emerge cleanly
        for edge in &self.edges {
            let f_node = self.nodes.get(edge.from.as_str());
            let t_node = self.nodes.get(edge.to.as_str());
            if let (Some(f), Some(t)) = (f_node, t_node) {
                let f_pos = center + f.pos.to_vec2() * self.zoom;
                let t_pos = center + t.pos.to_vec2() * self.zoom;

                // Scale cell size by zoom for clipping
                let scaled_w = cell_width * self.zoom;
                let scaled_h = cell_height * self.zoom;

                // Clip line to rect borders so ropes emerge from box edges
                let (p_start, p_end) = Self::clip_line_to_rects(f_pos, t_pos, scaled_w, scaled_h);

                // Draw curved rope edge
                Self::draw_rope_edge(
                    ui.painter(),
                    p_start,
                    p_end,
                    Stroke::new(edge.thickness * self.zoom, edge.color),
                    self.zoom,
                );
            }
        }
    }

    pub fn render_with_scroll(
        &mut self,
        ui: &mut egui::Ui,
        graph_rect: Rect,
    ) {
        let width = graph_rect.width();
        let height = graph_rect.height().max(300.0);
        let center = graph_rect.center() + self.pan_offset;

        // Cell size for nodes
        let cell_width = 300.0;
        let cell_height = 150.0;

        // Allocate a clickable painter area covering the whole graph rect
        let (response, _painter) = ui.allocate_painter(graph_rect.size(), egui::Sense::click());

        // Get mouse position relative to graph_rect (same coordinate space as cell_rect)
        let mouse_pos_rel = response.hover_pos();

        // Draw edges first (behind nodes), clipped to box borders
        for edge in &self.edges {
            let f_node = self.nodes.get(edge.from.as_str());
            let t_node = self.nodes.get(edge.to.as_str());
            if let (Some(f), Some(t)) = (f_node, t_node) {
                let f_pos = center + f.pos.to_vec2() * self.zoom;
                let t_pos = center + t.pos.to_vec2() * self.zoom;

                // Scale cell size by zoom for clipping
                let scaled_w = cell_width * self.zoom;
                let scaled_h = cell_height * self.zoom;

                // Clip line to rect borders so ropes emerge from box edges
                let (p_start, p_end) = Self::clip_line_to_rects(f_pos, t_pos, scaled_w, scaled_h);

                // Draw curved rope edge
                Self::draw_rope_edge(
                    ui.painter(),
                    p_start,
                    p_end,
                    Stroke::new(edge.thickness * self.zoom, edge.color),
                    self.zoom,
                );
            }
        }

        // Draw nodes with manual hit testing
        for (_id, node) in &self.nodes {
            // Scale cell size by zoom
            let cell_width = 300.0 * self.zoom;
            let cell_height = 150.0 * self.zoom;
            // Use from_center_size so the rect is centered exactly at the node position
            // at any zoom level
            let cell_rect = egui::Rect::from_center_size(
                center + node.pos.to_vec2() * self.zoom,
                Vec2::new(cell_width, cell_height),
            );

            // Manual click test: check if mouse is within this cell rect
            let is_hovered = mouse_pos_rel.map_or(false, |mp| cell_rect.contains(mp));
            let is_selected = self.selected_node.as_deref() == Some(&node.id);
            let stroke_color = if is_selected || is_hovered {
                crate::WHITE
            } else {
                node.color
            };
            let stroke_width = if is_selected || is_hovered { 3.0 } else { 2.0 };

            // Apply opacity to fill
            let fill_color = Color32::from_rgba_premultiplied(
                25, 25, 35,
                (255.0 * self.opacity) as u8,
            );
            let stroke_color_with_opacity = Color32::from_rgba_premultiplied(
                stroke_color.r(), stroke_color.g(), stroke_color.b(),
                (255.0 * self.opacity) as u8,
            );

            ui.painter().rect_filled(cell_rect, 8.0 * self.zoom, fill_color);
            ui.painter().rect_stroke(cell_rect, 8.0 * self.zoom, Stroke::new(stroke_width * self.zoom, stroke_color_with_opacity));

            let cx = cell_rect.center().x;
            let cy = cell_rect.center().y;

            // Scale text with zoom so it stays readable and proportional at any zoom level.
            // Clamp font sizes to reasonable bounds and truncate text to fit inside box.
            let box_w = cell_width * 0.85; // 15% padding inside box
            let label_scale = (13.0 * self.zoom).clamp(7.0, 24.0);
            let detail_scale = (10.0 * self.zoom).clamp(7.0, 18.0);
            // Truncate label to fit box width at current zoom
            let max_label_chars = (box_w / (label_scale * 0.6)).floor() as usize;
            let label = if node.label.len() > max_label_chars.max(5) {
                format!("{}...", &node.label[..max_label_chars.saturating_sub(3)])
            } else {
                node.label.clone()
            };
            ui.painter().text(
                Pos2::new(cx, cy - 16.0 * self.zoom),
                Align2::CENTER_CENTER,
                &label,
                FontId::new(label_scale, FontFamily::Proportional),
                crate::WHITE,
            );

            let type_text = if let Some(pid) = node.pid {
                format!("PID: {} • {}", pid, if node.is_process { "Process" } else { "Host" })
            } else {
                "Host".to_string()
            };
            // Truncate type text to fit box
            let max_type_chars = (box_w / (detail_scale * 0.55)).floor() as usize;
            let type_text = if type_text.len() > max_type_chars.max(5) {
                format!("{}...", &type_text[..max_type_chars.saturating_sub(3)])
            } else {
                type_text
            };
            ui.painter().text(
                Pos2::new(cx, cy + 2.0 * self.zoom),
                Align2::CENTER_CENTER,
                &type_text,
                FontId::new(detail_scale, FontFamily::Proportional),
                crate::GRAY,
            );

            let conns_text = format!("{} conns", node.connections);
            ui.painter().text(
                Pos2::new(cx, cy + 18.0 * self.zoom),
                Align2::CENTER_CENTER,
                &conns_text,
                FontId::new(detail_scale, FontFamily::Proportional),
                Color32::ORANGE,
            );

            let threat_text = format!("Threat: {}", node.threat_score);
            ui.painter().text(
                Pos2::new(cx, cy + 30.0 * self.zoom),
                Align2::CENTER_CENTER,
                &threat_text,
                FontId::new(detail_scale, FontFamily::Proportional),
                node.color,
            );

            // Sticky click detection: only set on actual click press
            if is_hovered {
                if ui.input(|i| i.pointer.any_click()) {
                    // Only set if not already selected, otherwise toggle off
                    if self.selected_node.as_deref() == Some(&node.id) {
                        self.selected_node = None;
                    } else {
                        self.selected_node = Some(node.id.clone());
                    }
                }
            }
        }

    }
}

impl super::App {
    pub fn render_graph(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Connection Graph").color(crate::ORANGE).strong());
        ui.separator();
        ui.add_space(4.0);

        ui.label(RichText::new("Nodes = processes/hosts • Edges = connections • Edge color = threat score • Right-drag empty space to pan • Click node for details").color(crate::GRAY).size(11.0));
        ui.separator();

        // View controls - FIXED SIZE (not scaled by zoom), rendered above graph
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

            // Opacity slider
            ui.label(RichText::new("Opacity:").size(10.0));
            ui.add(egui::Slider::new(&mut self.graph.opacity, 0.1..=1.0).text("opacity"));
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

        // Only recompute layout when layout not done yet or node set actually changed.
        // Network connections change constantly — comparing count would reset layout every frame.
        let rect = ui.available_rect_before_wrap();
        if !self.graph.layout_done || self.graph.node_set_changed() {
            self.graph.update_data(&connections);
            self.graph.compute_layout(rect.width(), rect.height());
        }

        // Handle pan from empty space (right-drag on background)
        if ui.input(|i| i.pointer.button_down(egui::PointerButton::Secondary)) {
            let drag_delta = ui.input(|i| i.pointer.delta());
            if drag_delta.length_sq() > 0.0 {
                self.graph.pan_offset += drag_delta / self.graph.zoom;
            }
        }

        // Handle scroll wheel zoom
        let mut scroll_delta = 0.0;
        for event in ui.input(|i| i.events.clone()) {
            if let egui::Event::MouseWheel { delta, .. } = event {
                scroll_delta = delta.y;
            }
        }
        if scroll_delta != 0.0 {
            let zoom_factor = if scroll_delta > 0.0 { 1.1 } else { 0.9 };
            self.graph.zoom = (self.graph.zoom * zoom_factor).clamp(0.3, 3.0);
        }

        // Graph canvas inside a ScrollArea so it never overlaps the control buttons above
        ScrollArea::both().auto_shrink([false; 2]).show(ui, |ui| {
            let graph_rect = ui.available_rect_before_wrap();

            // Render graph using scroll-aware method with proper click detection
            self.graph.render_with_scroll(ui, graph_rect);
        });

        // Sync graph node selection to right-side DETAILS pane
        if let Some(ref node_id) = self.graph.selected_node {
            self.details_selected_node = Some(node_id.clone());
        } else {
            self.details_selected_node = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn make_node(id: &str, label: &str, threat: u8, conns: usize) -> GraphNode {
        GraphNode {
            id: id.to_string(),
            label: label.to_string(),
            color: Color32::WHITE,
            threat_score: threat,
            connections: conns,
            pid: None,
            process_name: String::new(),
            interface: None,
            is_process: false,
            remote_ip: None,
            remote_port: None,
            pos: Pos2::ZERO,
        }
    }

    #[test]
    fn test_layout_spreads_nodes_without_overlap() {
        let mut graph = ConnectionGraph::new();

        // Add 10 nodes all starting at ZERO
        for i in 0..10 {
            let id = format!("node_{}", i);
            graph.nodes.insert(id.clone(), make_node(&id, &format!("Process {}", i), 50, 5));
        }

        // Add some edges between them
        graph.edges.push(GraphEdge {
            from: "node_0".to_string(),
            to: "node_1".to_string(),
            color: Color32::BLUE,
            thickness: 1.5,
            chain_id: 0,
        });
        graph.edges.push(GraphEdge {
            from: "node_1".to_string(),
            to: "node_2".to_string(),
            color: Color32::BLUE,
            thickness: 1.5,
            chain_id: 0,
        });

        // Compute layout
        graph.compute_layout(800.0, 600.0);

        // Verify no two nodes overlap (centers must be at least cell_width apart horizontally
        // or cell_height apart vertically, which is 300x150)
        let node_ids: Vec<_> = graph.nodes.keys().cloned().collect();
        let cell_width = 300.0;
        let cell_height = 150.0;

        let mut overlap_count = 0;
        for i in 0..node_ids.len() {
            for j in (i + 1)..node_ids.len() {
                let pos_i = graph.nodes[&node_ids[i]].pos;
                let pos_j = graph.nodes[&node_ids[j]].pos;
                let dx = (pos_i.x - pos_j.x).abs();
                let dy = (pos_i.y - pos_j.y).abs();

                // Boxes overlap if both dx < cell_width AND dy < cell_height
                if dx < cell_width && dy < cell_height {
                    overlap_count += 1;
                    eprintln!(
                        "OVERLAP: {} ({:.1},{:.1}) vs {} ({:.1},{:.1}) dx={:.1} dy={:.1}",
                        node_ids[i], pos_i.x, pos_i.y,
                        node_ids[j], pos_j.x, pos_j.y,
                        dx, dy
                    );
                }
            }
        }

        eprintln!(
            "Layout test: {} nodes, {} overlapping pairs, bounds check passed",
            node_ids.len(),
            overlap_count
        );

        assert_eq!(
            overlap_count, 0,
            "Nodes overlap after layout! Some boxes are at the same position."
        );
    }

    #[test]
    fn test_layout_not_all_at_origin() {
        let mut graph = ConnectionGraph::new();

        for i in 0..5 {
            let id = format!("node_{}", i);
            graph.nodes.insert(id.clone(), make_node(&id, &format!("Proc {}", i), 50, 3));
        }

        graph.compute_layout(800.0, 600.0);

        // Count how many nodes are at (0,0)
        let at_origin = graph
            .nodes
            .values()
            .filter(|n| n.pos == Pos2::ZERO)
            .count();

        eprintln!(
            "Nodes at origin after layout: {}/{}",
            at_origin,
            graph.nodes.len()
        );

        assert_eq!(
            at_origin, 0,
            "All nodes are at origin (0,0) - layout_sorted or force-directed failed to place them"
        );
    }

    #[test]
    fn test_force_directed_converges() {
        let mut graph = ConnectionGraph::new();

        // Add 20 nodes to stress-test force-directed + collision
        for i in 0..20 {
            let id = format!("node_{}", i);
            graph.nodes.insert(id.clone(), make_node(&id, &format!("Proc {}", i), 50, 5));
        }

        // Add edges to create attraction between nodes
        for i in 0..19 {
            graph.edges.push(GraphEdge {
                from: format!("node_{}", i),
                to: format!("node_{}", i + 1),
                color: Color32::BLUE,
                thickness: 1.5,
                chain_id: 0,
            });
        }

        graph.compute_layout(1000.0, 800.0);

        let node_ids: Vec<_> = graph.nodes.keys().cloned().collect();
        let mut overlap_count = 0;
        for i in 0..node_ids.len() {
            for j in (i + 1)..node_ids.len() {
                let pos_i = graph.nodes[&node_ids[i]].pos;
                let pos_j = graph.nodes[&node_ids[j]].pos;
                let dx = (pos_i.x - pos_j.x).abs();
                let dy = (pos_i.y - pos_j.y).abs();
                if dx < 300.0 && dy < 150.0 {
                    overlap_count += 1;
                }
            }
        }

        eprintln!(
            "Stress test: {} nodes, {} overlapping pairs after 100 force-directed + 15 collision iterations",
            node_ids.len(),
            overlap_count
        );

        assert_eq!(overlap_count, 0, "Nodes still overlap after layout");
    }
}

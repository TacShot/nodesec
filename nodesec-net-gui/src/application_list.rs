//! Application List tab - shows applications grouped by network connections

use egui::{Color32, RichText};
use std::collections::HashMap;

use crate::state::FilterSettings;
use crate::{SortDir, SortField};
use nodesec_core::models::NetworkConnection;

use crate::App;

impl App {
    pub fn render_application_list(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Application List").color(crate::ORANGE).strong());
        ui.separator();
        ui.add_space(4.0);

        ui.label(RichText::new("Applications with network connections").color(crate::GRAY).size(11.0));
        ui.add_space(8.0);

        // Sort controls
        ui.horizontal(|ui| {
            ui.label(RichText::new("Sort by:").color(crate::TEXT_MUTED).size(10.0));
            let sort_label = match self.app_sort_field {
                SortField::Process => "Name",
                SortField::ThreatScore => "Threat",
                SortField::Connections => "Conns",
                _ => "Name",
            };
            let sort_icon = match self.app_sort_dir {
                SortDir::Asc => "▲",
                SortDir::Desc => "▼",
            };
            if ui.button(format!("{} {}", sort_label, sort_icon)).clicked() {
                self.app_sort_dir.toggle();
            }
            ui.add_space(8.0);
            if ui.button("Name ▲▼").clicked() {
                if self.app_sort_field == SortField::Process {
                    self.app_sort_dir.toggle();
                } else {
                    self.app_sort_field = SortField::Process;
                    self.app_sort_dir = SortDir::Asc;
                }
            }
            if ui.button("Threat ▲▼").clicked() {
                if self.app_sort_field == SortField::ThreatScore {
                    self.app_sort_dir.toggle();
                } else {
                    self.app_sort_field = SortField::ThreatScore;
                    self.app_sort_dir = SortDir::Desc;
                }
            }
            if ui.button("Conns ▲▼").clicked() {
                if self.app_sort_field == SortField::Connections {
                    self.app_sort_dir.toggle();
                } else {
                    self.app_sort_field = SortField::Connections;
                    self.app_sort_dir = SortDir::Desc;
                }
            }
        });
        ui.add_space(8.0);

        let connections = self.monitor_state.connections.lock().unwrap();
        let terminated = self.monitor_state.terminated_pids.lock().unwrap().clone();

        // Group connections by process name (clone into owned data to avoid borrow issues)
        let mut app_map: HashMap<String, Vec<crate::state::ConnectionItem>> = HashMap::new();
        for item in connections.iter() {
            if terminated.contains(&item.connection.pid) {
                continue;
            }
            let key = if item.connection.process_name.is_empty() {
                "unknown".to_string()
            } else {
                item.connection.process_name.clone()
            };
            app_map.entry(key).or_default().push(item.clone());
        }
        drop(connections);

        if app_map.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("No applications with network connections captured yet.").color(crate::GRAY));
            });
            return;
        }

        // Build app list with sort keys
        let mut apps: Vec<(String, Vec<crate::state::ConnectionItem>, u8)> = app_map
            .into_iter()
            .map(|(name, conns)| {
                let max_threat = conns.iter().map(|c| c.connection.threat_score).max().unwrap_or(0);
                (name, conns, max_threat)
            })
            .collect();

        // Apply sort
        match self.app_sort_field {
            SortField::Process => {
                if self.app_sort_dir == SortDir::Asc {
                    apps.sort_by(|a, b| {
                        a.0.cmp(&b.0)  // process name ascending
                            .then_with(|| {
                                // PID ascending as tiebreaker
                                let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                pid_a.cmp(&pid_b)
                            })
                    });
                } else {
                    apps.sort_by(|a, b| {
                        b.0.cmp(&a.0)  // process name descending
                            .then_with(|| {
                                let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                pid_a.cmp(&pid_b)
                            })
                    });
                }
            }
            SortField::ThreatScore => {
                if self.app_sort_dir == SortDir::Asc {
                    apps.sort_by(|a, b| {
                        a.2.cmp(&b.2)  // threat score ascending
                            .then_with(|| a.1.len().cmp(&b.1.len()))  // then connections ascending
                            .then_with(|| {
                                let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                pid_a.cmp(&pid_b)
                            })
                            .then_with(|| a.0.cmp(&b.0))  // then name ascending
                    });
                } else {
                    apps.sort_by(|a, b| {
                        b.2.cmp(&a.2)  // threat score descending
                            .then_with(|| b.1.len().cmp(&a.1.len()))  // then connections descending
                            .then_with(|| {
                                let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                pid_a.cmp(&pid_b)
                            })
                            .then_with(|| a.0.cmp(&b.0))  // then name ascending
                    });
                }
            }
            SortField::Connections => {
                if self.app_sort_dir == SortDir::Asc {
                    apps.sort_by(|a, b| {
                        a.1.len().cmp(&b.1.len())  // connections ascending
                            .then_with(|| a.2.cmp(&b.2))  // then threat score ascending
                            .then_with(|| {
                                let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                pid_a.cmp(&pid_b)
                            })
                            .then_with(|| a.0.cmp(&b.0))  // then name ascending
                    });
                } else {
                    apps.sort_by(|a, b| {
                        b.1.len().cmp(&a.1.len())  // connections descending
                            .then_with(|| b.2.cmp(&a.2))  // then threat score descending
                            .then_with(|| {
                                let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                                pid_a.cmp(&pid_b)
                            })
                            .then_with(|| a.0.cmp(&b.0))  // then name ascending
                    });
                }
            }
            _ => {
                apps.sort_by(|a, b| {
                    b.2.cmp(&a.2)  // threat score descending
                        .then_with(|| b.1.len().cmp(&a.1.len()))  // then connections descending
                        .then_with(|| {
                            let pid_a = a.1.first().map(|c| c.connection.pid).unwrap_or(0);
                            let pid_b = b.1.first().map(|c| c.connection.pid).unwrap_or(0);
                            pid_a.cmp(&pid_b)
                        })
                        .then_with(|| a.0.cmp(&b.0))  // then name ascending
                });
            }
        }

        // Summary count
        ui.label(
            RichText::new(format!("{} application(s) with network activity", apps.len()))
                .color(crate::WHITE)
                .strong(),
        );
        ui.add_space(8.0);

        for (name, conns, max_threat) in apps {
            let threat_color = match max_threat {
                0..=25 => crate::GREEN,
                26..=49 => crate::YELLOW,
                50..=74 => crate::ORANGE,
                75..=89 => Color32::from_rgb(255, 100, 100),
                _ => crate::RED,
            };

            // Get unique destination IPs
            let mut dest_ips: Vec<&std::net::IpAddr> = conns.iter().map(|c| &c.connection.dst_ip).collect();
            dest_ips.sort();
            dest_ips.dedup();

            // Get unique destination ports
            let mut dest_ports: Vec<u16> = conns.iter().map(|c| c.connection.dst_port).collect();
            dest_ports.sort();
            dest_ports.dedup();

            // Get process path from first connection
            let process_path = conns.iter().find_map(|c| c.connection.process_path.clone());

            ui.group(|ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    // App name and threat score
                    ui.label(
                        RichText::new(&name)
                            .color(threat_color)
                            .size(13.0)
                            .strong(),
                    );
                    ui.add_space(16.0);
                    ui.colored_label(
                        threat_color,
                        RichText::new(format!("Threat: {}", max_threat)).size(11.0),
                    );
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new(format!("{} conns", conns.len()))
                            .color(crate::TEXT_MUTED)
                            .size(11.0),
                    );

                    // Action buttons
                    ui.add_space(16.0);
                    if ui.button("Terminate").clicked() {
                        if let Some(first_conn) = conns.first() {
                            let pid = first_conn.connection.pid;
                            let pname = first_conn.connection.process_name.clone();
                            crate::monitor::terminate_process(pid, &pname, &self.monitor_state);
                            self.monitor_state.terminated_pids.lock().unwrap().insert(pid);
                        }
                    }
                    if let Some(path) = &process_path {
                        if ui.button("Open Folder").clicked() {
                            #[cfg(target_os = "macos")]
                            {
                                let _ = std::process::Command::new("open")
                                    .args(["-R", path])
                                    .spawn();
                            }
                            #[cfg(target_os = "linux")]
                            {
                                let _ = std::process::Command::new("xdg-open")
                                    .args([std::path::Path::new(path).parent().unwrap_or(std::path::Path::new("."))])
                                    .spawn();
                            }
                            #[cfg(target_os = "windows")]
                            {
                                let _ = std::process::Command::new("explorer")
                                    .args(["/select,", path])
                                    .spawn();
                            }
                        }
                        if ui.button("Copy Path").clicked() {
                            ui.output_mut(|o| o.copied_text = path.clone());
                        }
                    }
                });

                // Destinations
                let dest_str: Vec<String> = dest_ips.iter().map(|ip| ip.to_string()).collect();
                ui.label(RichText::new("Destinations:").color(crate::TEXT_MUTED).size(10.0));
                ui.label(RichText::new(dest_str.join(", ")).color(crate::WHITE).size(11.0));

                // Ports
                let port_str: Vec<String> = dest_ports.iter().map(|p| p.to_string()).collect();
                ui.label(RichText::new("Ports:").color(crate::TEXT_MUTED).size(10.0));
                ui.label(RichText::new(port_str.join(", ")).color(crate::WHITE).size(11.0));

                // Path
                if let Some(path) = &process_path {
                    ui.label(RichText::new("Path:").color(crate::TEXT_MUTED).size(10.0));
                    ui.label(RichText::new(path).color(crate::WHITE).size(10.0));
                }

                ui.add_space(4.0);
            });
        }
    }
}

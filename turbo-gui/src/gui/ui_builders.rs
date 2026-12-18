use iced::alignment::Horizontal;
use iced::highlighter::Theme as HighlighterTheme;
use iced::widget::container::Style as ContainerStyle;
use iced::widget::{
    button as button_widget, container as container_widget, image as image_widget,
    text_input as text_input_widget,
};
use iced::widget::{column, opaque, row, scrollable, space, stack, text, text_editor};
use iced::{Alignment, Background, Color, Element, Font, Length};

use super::app::{TurboGui, APP_ICON_PNG};
use super::styles::{
    ColorPalette, CustomButtonStyles, CustomContainerStyles, CustomTextInputStyle, Layout, Spacing,
    Typography,
};
use super::types::Message;
use super::types::{
    ConfigEntry, ConfigMsg, ConfigState, ConfirmAction, ConfirmMsg, EditorMsg, InstanceMsg, PinMsg,
};
use super::utils::{format_bytes, format_duration, format_host_port, tunnel_address_fields};
use crate::ipc::ConnectionMetrics;

impl TurboGui {
    /// Returns true if the editor modal is currently open.
    fn is_editor_open(&self) -> bool {
        self.editor_state.is_some()
    }

    /// Helper function to build a styled button with consistent styling and optional message handling.
    fn styled_button<'a>(
        label: &'a str,
        message: Option<Message>,
        style_fn: impl Fn(&iced::Theme, button_widget::Status) -> button_widget::Style + 'a,
    ) -> Element<'a, Message> {
        let text_color = if message.is_some() {
            ColorPalette::TEXT_PRIMARY
        } else {
            ColorPalette::TEXT_MUTED
        };

        let mut btn = button_widget(text(label).color(text_color).size(Typography::BODY))
            .padding([Spacing::BUTTON_V, Spacing::LG]);

        if let Some(msg) = message {
            btn = btn.on_press(msg);
        }

        btn.style(style_fn).into()
    }

    /// Helper to render a sleek status pill badge.
    fn status_badge<'a>(label: &'a str, dot_color: Color, bg: Color) -> Element<'a, Message> {
        container_widget(
            row![
                text("●").size(10.0).color(dot_color),
                text(label).size(Typography::CAPTION).color(dot_color),
            ]
            .spacing(6.0)
            .align_y(Alignment::Center),
        )
        .padding([4.0, 10.0])
        .style(move |_theme| CustomContainerStyles::badge(bg, dot_color))
        .into()
    }

    /// Builds the confirmation modal overlay.
    pub fn build_confirmation_modal(&self) -> Element<'_, Message> {
        let confirmation_state = match self.confirmation_state.as_ref() {
            Some(state) => state,
            None => {
                return container_widget(text(""))
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into();
            }
        };

        let title = text(&confirmation_state.title)
            .size(Typography::TITLE)
            .color(ColorPalette::TEXT_PRIMARY);

        let message = text(&confirmation_state.message)
            .size(Typography::BODY)
            .color(ColorPalette::TEXT_SECONDARY)
            .width(Length::Fixed(Layout::PIN_MODAL_WIDTH));

        let confirm_button = if matches!(&confirmation_state.confirm_action, ConfirmAction::Dismiss)
        {
            Self::styled_button(
                "OK",
                Some(Message::Confirm(ConfirmMsg::Confirm)),
                |theme, status| CustomButtonStyles::primary_fn()(theme, status),
            )
        } else {
            Self::styled_button(
                "Confirm",
                Some(Message::Confirm(ConfirmMsg::Confirm)),
                |theme, status| CustomButtonStyles::danger_fn()(theme, status),
            )
        };

        let cancel_button = Self::styled_button(
            "Cancel",
            Some(Message::Confirm(ConfirmMsg::Cancel)),
            |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
        );

        let button_row = row![cancel_button, confirm_button]
            .spacing(Spacing::MD)
            .align_y(Alignment::Center);

        let modal_content = column![title, message, button_row]
            .spacing(Spacing::XL)
            .width(Length::Shrink)
            .height(Length::Shrink)
            .align_x(Alignment::End);

        let modal_box = container_widget(modal_content)
            .padding(Spacing::XXL)
            .width(Length::Shrink)
            .height(Length::Shrink)
            .style(|_theme| CustomContainerStyles::modal());

        let backdrop = opaque(
            container_widget(text(""))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|_theme| ContainerStyle {
                    background: Some(Background::Color(ColorPalette::BACKDROP_OVERLAY)),
                    ..ContainerStyle::default()
                }),
        );

        let centered_modal = container_widget(modal_box)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill);

        stack![backdrop, centered_modal]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    /// Builds the TOML editor modal overlay.
    pub fn build_editor_modal(&self) -> Element<'_, Message> {
        let editor_state = match self.editor_state.as_ref() {
            Some(state) => state,
            None => {
                return container_widget(text(""))
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into();
            }
        };

        let editor = text_editor(&editor_state.content)
            .height(Length::Fill)
            .on_action(|action| Message::Editor(EditorMsg::Action(action)))
            .highlight("toml", HighlighterTheme::SolarizedDark)
            .font(Font::MONOSPACE);

        let header = column![
            text(format!("Edit Profile — {}", editor_state.config_name))
                .size(Typography::TITLE)
                .color(ColorPalette::TEXT_PRIMARY),
            text("Changes are validated with Turbo's strict schema before saving securely (0600).")
                .size(Typography::CAPTION)
                .color(ColorPalette::TEXT_SECONDARY),
        ]
        .spacing(Spacing::XS);

        let save_button = Self::styled_button(
            "Save Changes",
            Some(Message::Editor(EditorMsg::Save)),
            |theme, status| CustomButtonStyles::primary_fn()(theme, status),
        );

        let cancel_button = Self::styled_button(
            "Cancel",
            Some(Message::Editor(EditorMsg::Close)),
            |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
        );

        let header_row = row![header, space::horizontal(), cancel_button, save_button]
            .spacing(Spacing::MD)
            .align_y(Alignment::Center)
            .width(Length::Fill);

        let modal_content = column![header_row, editor]
            .spacing(Spacing::LG)
            .width(Length::Fill)
            .height(Length::Fill);

        let modal_box = container_widget(modal_content)
            .padding(Spacing::XXL)
            .width(Length::Fixed(Layout::EDITOR_WIDTH))
            .height(Length::Fixed(Layout::EDITOR_HEIGHT))
            .style(|_theme| CustomContainerStyles::modal());

        container_widget(modal_box)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    /// Builds the left sidebar containing brand header, tunnel list, and "+ New Tunnel" button.
    pub fn build_config_selection_panel(&self) -> Element<'_, Message> {
        let connected_count = self
            .configs
            .values()
            .filter(|e| e.state.is_connected())
            .count();

        let brand_badge = if connected_count > 0 {
            Self::status_badge(
                "Protected",
                ColorPalette::SUCCESS,
                ColorPalette::SUCCESS_TINT,
            )
        } else {
            Self::status_badge(
                "Ready",
                ColorPalette::TEXT_SECONDARY,
                ColorPalette::BACKGROUND_TERTIARY,
            )
        };

        let brand_logo = image_widget(image_widget::Handle::from_bytes(APP_ICON_PNG))
            .width(Length::Fixed(34.0))
            .height(Length::Fixed(34.0));

        let brand_header = column![row![
            brand_logo,
            column![
                text("Turbo")
                    .size(Typography::HEADING)
                    .color(ColorPalette::TEXT_PRIMARY)
                    .font(Font {
                        weight: iced::font::Weight::Bold,
                        ..Font::DEFAULT
                    }),
                text("Stealth VPN")
                    .size(11.0)
                    .color(ColorPalette::TEXT_SECONDARY),
            ]
            .spacing(1.0),
            space::horizontal(),
            brand_badge,
        ]
        .spacing(Spacing::SM)
        .align_y(Alignment::Center)
        .width(Length::Fill),]
        .spacing(Spacing::XS);

        let section_label = text(format!("LOCATIONS ({})", self.configs.len()))
            .size(11.0)
            .color(ColorPalette::TEXT_MUTED);

        let config_buttons = self.build_config_button_list();
        let new_config_button = self.build_new_config_button();

        let engine_card = container_widget(
            row![
                text("●").size(10.0).color(ColorPalette::SUCCESS),
                text("BoringSSL")
                    .size(Typography::CAPTION)
                    .color(ColorPalette::TEXT_SECONDARY),
                space::horizontal(),
                text("Daemon Ready")
                    .size(11.0)
                    .color(ColorPalette::TEXT_MUTED),
            ]
            .spacing(6.0)
            .align_y(Alignment::Center)
            .width(Length::Fill),
        )
        .padding([Spacing::MD, Spacing::MD])
        .width(Length::Fill)
        .style(|_theme| CustomContainerStyles::card());

        container_widget(
            column![
                brand_header,
                container_widget(text("")).height(Length::Fixed(Spacing::XS)),
                section_label,
                config_buttons,
                new_config_button,
                engine_card,
            ]
            .spacing(Spacing::MD)
            .height(Length::Fill)
            .clip(false),
        )
        .width(Length::Fixed(245.0))
        .height(Length::Fill)
        .padding(Spacing::LG)
        .style(|_theme| CustomContainerStyles::panel())
        .into()
    }

    /// Builds the scrollable list of tunnel buttons.
    pub fn build_config_button_list(&self) -> Element<'_, Message> {
        let configs = self.configs.keys().collect::<Vec<_>>();

        scrollable(
            column(
                configs
                    .into_iter()
                    .map(|name| self.build_config_button(name)),
            )
            .spacing(Spacing::SM),
        )
        .height(Length::Fill)
        .into()
    }

    /// Builds a single modern sidebar tunnel row with status dot and host subtitle.
    pub fn build_config_button<'a>(&self, name: &'a str) -> Element<'a, Message> {
        let is_editor_open = self.is_editor_open();
        let has_active_instance = self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance());

        let entry = self.configs.get(name);
        let (dot_color, subtitle) = match entry {
            Some(e) => {
                let color = match &e.state {
                    ConfigState::Connected { .. } => ColorPalette::SUCCESS,
                    ConfigState::Connecting { .. } | ConfigState::Disconnecting => {
                        ColorPalette::WARNING
                    }
                    ConfigState::Error { .. } => ColorPalette::ERROR,
                    ConfigState::Idle => ColorPalette::TEXT_MUTED,
                };
                let sub = match &e.parsed {
                    Some(cfg) => format_host_port(&cfg.server.host, cfg.server.port),
                    None => "Invalid config".to_string(),
                };
                (color, sub)
            }
            None => (ColorPalette::TEXT_MUTED, String::new()),
        };

        let row_content = row![
            text("●").size(10.0).color(dot_color),
            column![
                text(name)
                    .color(ColorPalette::TEXT_PRIMARY)
                    .size(Typography::BODY),
                text(subtitle).color(ColorPalette::TEXT_MUTED).size(11.0),
            ]
            .spacing(1.0)
            .width(Length::Fill),
        ]
        .spacing(Spacing::MD)
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let mut btn = button_widget(row_content)
            .width(Length::Fill)
            .padding([Spacing::MD, Spacing::MD]);

        if !is_editor_open && !has_active_instance {
            btn = btn.on_press(Message::Config(ConfigMsg::Selected(name.to_string())));
        }

        let is_selected = self.selected_config.as_deref() == Some(name);

        if is_selected {
            btn.style(CustomButtonStyles::selected_fn())
        } else if is_editor_open || has_active_instance {
            btn.style(|_theme, _status| CustomButtonStyles::disabled())
        } else {
            btn.style(CustomButtonStyles::sidebar_item_fn())
        }
        .into()
    }

    /// Builds the "+ New Tunnel" button at the bottom of the sidebar.
    pub fn build_new_config_button(&self) -> Element<'_, Message> {
        let is_editor_open = self.is_editor_open();
        let has_active_instance = self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance());

        let label = text("+ New Tunnel")
            .color(if is_editor_open || has_active_instance {
                ColorPalette::TEXT_MUTED
            } else {
                ColorPalette::ACCENT_CYAN
            })
            .size(Typography::BODY)
            .center()
            .width(Length::Fill);

        let mut btn = button_widget(label)
            .width(Length::Fill)
            .padding([Spacing::MD, Spacing::MD]);

        if !is_editor_open && !has_active_instance {
            btn = btn.on_press(Message::Config(ConfigMsg::New));
        }

        if is_editor_open || has_active_instance {
            btn.style(|_theme, _status| CustomButtonStyles::disabled())
        } else {
            btn.style(CustomButtonStyles::secondary_fn())
        }
        .into()
    }

    /// Builds the right workspace panel containing hero connection card, telemetry, and details.
    pub fn build_config_details_panel(&self) -> Element<'_, Message> {
        let content = match self.selected_config.as_ref() {
            Some(config_name) => {
                if let Some(entry) = self.configs.get(config_name) {
                    self.build_selected_config_content(entry)
                } else {
                    self.build_no_selection_content()
                }
            }
            None => self.build_no_selection_content(),
        };

        container_widget(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(Spacing::XL)
            .style(|_theme| CustomContainerStyles::panel())
            .into()
    }

    /// Builds the selected tunnel workspace: Hero Connection Card, Live Telemetry, Config Grid, Pin Card.
    pub fn build_selected_config_content<'a>(
        &'a self,
        entry: &'a ConfigEntry,
    ) -> Element<'a, Message> {
        let hero_card = self.build_hero_connection_card(entry);
        let config_view = self.build_config_view_section(entry);
        let pin_section = self.build_pin_section(entry);

        let mut sections: Vec<Element<'a, Message>> = vec![hero_card];

        if let Some(metrics) = entry.state.metrics() {
            sections.push(self.build_telemetry_section(metrics));
        }

        sections.push(config_view);
        sections.push(pin_section);

        scrollable(column(sections).spacing(Spacing::LG).width(Length::Fill))
            .height(Length::Fill)
            .into()
    }

    /// Builds the Hero Connection Card combining profile name, live status pill, primary Connect/Disconnect CTA, and Edit/Delete actions.
    fn build_hero_connection_card<'a>(&'a self, entry: &'a ConfigEntry) -> Element<'a, Message> {
        let (status_label, status_color, badge_bg, card_style) = match &entry.state {
            ConfigState::Idle => (
                "Disconnected".to_string(),
                ColorPalette::TEXT_SECONDARY,
                ColorPalette::BACKGROUND_TERTIARY,
                CustomContainerStyles::status_section(),
            ),
            ConfigState::Connecting { .. } => (
                "Connecting...".to_string(),
                ColorPalette::WARNING,
                ColorPalette::WARNING_TINT,
                CustomContainerStyles::status_connecting(),
            ),
            ConfigState::Connected { .. } => (
                "Connected & Protected".to_string(),
                ColorPalette::SUCCESS,
                ColorPalette::SUCCESS_TINT,
                CustomContainerStyles::status_connected(),
            ),
            ConfigState::Disconnecting => (
                "Disconnecting...".to_string(),
                ColorPalette::WARNING,
                ColorPalette::WARNING_TINT,
                CustomContainerStyles::status_connecting(),
            ),
            ConfigState::Error { error } => (
                format!("Error: {error}"),
                ColorPalette::ERROR,
                ColorPalette::ERROR_TINT,
                CustomContainerStyles::status_error(),
            ),
        };

        let name_input = self.build_config_name_input(entry);
        let action_buttons = self.build_action_buttons_from_state(&entry.state);

        let badge = container_widget(
            row![
                text("●").size(10.0).color(status_color),
                text(status_label)
                    .size(Typography::CAPTION)
                    .color(status_color),
            ]
            .spacing(6.0)
            .align_y(Alignment::Center),
        )
        .padding([4.0, 12.0])
        .style(move |_theme| CustomContainerStyles::badge(badge_bg, status_color));

        let top_row = row![
            column![
                text("ACTIVE PROFILE")
                    .size(10.5)
                    .color(ColorPalette::TEXT_MUTED),
                name_input,
            ]
            .spacing(Spacing::XS)
            .width(Length::FillPortion(2)),
            space::horizontal().width(Length::Fixed(Spacing::LG)),
            badge,
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill);

        container_widget(
            column![top_row, action_buttons]
                .spacing(Spacing::LG)
                .width(Length::Fill),
        )
        .style(move |_theme| card_style)
        .padding(Spacing::XL)
        .width(Length::Fill)
        .into()
    }

    /// Builds the configuration name input field.
    pub fn build_config_name_input(&self, entry: &ConfigEntry) -> Element<'_, Message> {
        let is_editor_open = self.is_editor_open();
        let has_active_instance = self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance());

        let mut input = text_input_widget("Profile name", &entry.config.name)
            .padding([Spacing::BUTTON_V, Spacing::MD])
            .size(Typography::HEADING);

        if !is_editor_open && !has_active_instance {
            input = input
                .on_input(|s| Message::Config(ConfigMsg::NameChanged(s)))
                .on_submit(Message::Config(ConfigMsg::NameSaved));
        }

        input.style(CustomTextInputStyle::default_fn()).into()
    }

    /// Builds the 4-tile live telemetry card shown when connected.
    fn build_telemetry_section(&self, metrics: &ConnectionMetrics) -> Element<'_, Message> {
        let transport_val = metrics
            .active_protocol
            .clone()
            .unwrap_or_else(|| "TLS".to_string());

        let stats_row = row![
            self.build_metric_tile(
                "DOWNLOAD",
                format_bytes(metrics.bytes_received),
                ColorPalette::ACCENT_CYAN
            ),
            self.build_metric_tile(
                "UPLOAD",
                format_bytes(metrics.bytes_sent),
                ColorPalette::SUCCESS
            ),
            self.build_metric_tile(
                "DURATION",
                format_duration(metrics.connection_duration),
                ColorPalette::TEXT_PRIMARY
            ),
            self.build_metric_tile("TRANSPORT", transport_val, ColorPalette::ACCENT_CYAN),
        ]
        .spacing(Spacing::MD)
        .width(Length::Fill);

        let mut ip_tiles: Vec<Element<'_, Message>> = Vec::new();
        for (label, value) in
            tunnel_address_fields(metrics.client_address, metrics.client_address_v6)
        {
            ip_tiles.push(
                self.build_owned_config_field(label.replacen("Tunnel IP", "Client IP", 1), value),
            );
        }
        for (label, value) in
            tunnel_address_fields(metrics.server_address, metrics.server_address_v6)
        {
            ip_tiles.push(
                self.build_owned_config_field(label.replacen("Tunnel IP", "Server IP", 1), value),
            );
        }

        let mut body = column![
            text("LIVE TELEMETRY")
                .size(11.0)
                .color(ColorPalette::TEXT_MUTED),
            stats_row,
        ]
        .spacing(Spacing::MD)
        .width(Length::Fill);

        if !ip_tiles.is_empty() {
            body = body.push(row(ip_tiles).spacing(Spacing::XL).width(Length::Fill));
        }

        container_widget(body)
            .padding(Spacing::LG)
            .width(Length::Fill)
            .style(|_theme| CustomContainerStyles::card())
            .into()
    }

    fn build_metric_tile(
        &self,
        label: &'static str,
        value: String,
        accent: Color,
    ) -> Element<'_, Message> {
        container_widget(
            column![
                text(label).size(10.5).color(ColorPalette::TEXT_MUTED),
                text(value).size(Typography::HEADING).color(accent),
            ]
            .spacing(Spacing::XS),
        )
        .padding([Spacing::MD, Spacing::LG])
        .width(Length::Fill)
        .style(|_theme| CustomContainerStyles::metric_tile())
        .into()
    }

    /// Builds the configuration overview card in a clean 2-column grid.
    pub fn build_config_view_section(&self, entry: &ConfigEntry) -> Element<'_, Message> {
        let mut body = column![text("CONFIGURATION")
            .size(11.0)
            .color(ColorPalette::TEXT_MUTED),]
        .spacing(Spacing::MD)
        .width(Length::Fill);

        if let Some(ref config) = entry.parsed {
            let protocols_display = config
                .transport
                .protocols
                .iter()
                .map(|protocol| protocol.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            let cdn_display = format!(
                "WS: {} · gRPC: {}",
                on_off(config.transport.websocket.cdn),
                on_off(config.transport.grpc.cdn)
            );

            let pins_display = match config.camouflage.server_pins.len() {
                0 => "None configured".to_string(),
                1 => "1 pin configured".to_string(),
                count => format!("{count} pins configured"),
            };

            let routes_display = if config.network.routes.is_empty() {
                "None (no routes configured)".to_string()
            } else {
                config
                    .network
                    .routes
                    .iter()
                    .map(|route| route.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };

            let dns_servers_display = if config.network.dns_servers.is_empty() {
                "Auto (VPN fallback on full tunnel)".to_string()
            } else {
                config
                    .network
                    .dns_servers
                    .iter()
                    .map(|dns| dns.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };

            let pairs = vec![
                (
                    "Server Endpoint",
                    format_host_port(&config.server.host, config.server.port),
                ),
                ("Username", config.authentication.username.clone()),
                ("Protocols", protocols_display),
                ("Camouflage Mode", config.camouflage.mode.clone()),
                ("Camouflage SNI", config.camouflage.target_sni.clone()),
                (
                    "Camouflage Secret",
                    if config.camouflage.secret.is_some() {
                        "Configured (hidden)".to_string()
                    } else {
                        "Not configured".to_string()
                    },
                ),
                ("Server Pins", pins_display),
                ("CDN Mode", cdn_display),
                ("Routes", routes_display),
                ("DNS Servers", dns_servers_display),
            ];

            for chunk in pairs.chunks(2) {
                let mut r = row![].spacing(Spacing::LG).width(Length::Fill);
                for (label, value) in chunk {
                    r = r.push(
                        container_widget(
                            self.build_owned_config_field((*label).to_string(), value.clone()),
                        )
                        .padding([Spacing::SM, Spacing::MD])
                        .width(Length::Fill)
                        .style(|_theme| CustomContainerStyles::metric_tile()),
                    );
                }
                body = body.push(r);
            }
        } else {
            body = body.push(
                text("Configuration could not be loaded")
                    .size(Typography::BODY)
                    .color(ColorPalette::ERROR),
            );
        }

        if let Some(error) = &entry.parse_error {
            body = body.push(
                container_widget(
                    text(error.clone())
                        .size(Typography::SMALL)
                        .color(ColorPalette::ERROR),
                )
                .padding(Spacing::MD)
                .width(Length::Fill)
                .style(|_theme| CustomContainerStyles::status_error()),
            );
        }

        container_widget(body)
            .padding(Spacing::LG)
            .width(Length::Fill)
            .height(Length::Shrink)
            .style(|_theme| CustomContainerStyles::card())
            .into()
    }

    /// Builds a single configuration field display with owned strings.
    pub fn build_owned_config_field(&self, label: String, value: String) -> Element<'_, Message> {
        column![
            text(label)
                .size(Typography::CAPTION)
                .color(ColorPalette::TEXT_MUTED),
            text(value)
                .size(Typography::BODY)
                .color(ColorPalette::TEXT_PRIMARY)
        ]
        .spacing(Spacing::XS)
        .into()
    }

    /// Builds the server pin management section (fetch / paste).
    pub fn build_pin_section(&self, entry: &ConfigEntry) -> Element<'_, Message> {
        let busy = self.is_editor_open()
            || self.pin_paste_state.is_some()
            || self.pin_fetch_in_flight
            || entry.state.has_active_instance();

        let fetch_label = if self.pin_fetch_in_flight {
            "Fetching Pin..."
        } else {
            "Fetch Server Pin"
        };

        let fetch_button = if busy || entry.parsed.is_none() {
            Self::styled_button(fetch_label, None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                fetch_label,
                Some(Message::Pin(PinMsg::Fetch)),
                |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
            )
        };

        let paste_button = if busy {
            Self::styled_button("Paste Pin", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                "Paste Pin",
                Some(Message::Pin(PinMsg::PasteOpen)),
                |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
            )
        };

        container_widget(
            column![
                text("SERVER IDENTITY PINNING")
                    .size(11.0)
                    .color(ColorPalette::TEXT_MUTED),
                text(
                    "SPKI SHA-256 pins verify the server public key in camouflage mode. \
                     Fetch over TLS (TOFU) or paste output from `turbo pin --cert`."
                )
                .size(Typography::CAPTION)
                .color(ColorPalette::TEXT_SECONDARY),
                row![fetch_button, paste_button].spacing(Spacing::MD),
            ]
            .spacing(Spacing::SM)
            .height(Length::Shrink),
        )
        .padding(Spacing::LG)
        .width(Length::Fill)
        .height(Length::Shrink)
        .style(|_theme| CustomContainerStyles::card())
        .into()
    }

    /// Builds the "Paste pin" modal.
    pub fn build_pin_paste_modal(&self) -> Element<'_, Message> {
        let Some(state) = self.pin_paste_state.as_ref() else {
            return container_widget(text(""))
                .width(Length::Fill)
                .height(Length::Fill)
                .into();
        };

        let input = text_input_widget("sha256/...", &state.value)
            .on_input(|value| Message::Pin(PinMsg::PasteChanged(value)))
            .on_submit(Message::Pin(PinMsg::PasteConfirm))
            .padding([Spacing::BUTTON_V, Spacing::MD])
            .size(Typography::BODY)
            .style(CustomTextInputStyle::default_fn());

        let cancel_button = Self::styled_button(
            "Cancel",
            Some(Message::Pin(PinMsg::PasteCancel)),
            |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
        );
        let insert_button = Self::styled_button(
            "Insert Pin",
            Some(Message::Pin(PinMsg::PasteConfirm)),
            |theme, status| CustomButtonStyles::primary_fn()(theme, status),
        );

        let mut content = column![
            text(format!("Paste Server Pin — {}", state.config_name))
                .size(Typography::TITLE)
                .color(ColorPalette::TEXT_PRIMARY),
            text("Validated before insertion into camouflage.server_pins.")
                .size(Typography::BODY)
                .color(ColorPalette::TEXT_SECONDARY),
            input,
        ]
        .spacing(Spacing::LG)
        .width(Length::Fill);

        if let Some(error) = &state.error {
            content = content.push(
                text(error.clone())
                    .size(Typography::CAPTION)
                    .color(ColorPalette::ERROR),
            );
        }

        content = content.push(
            row![space::horizontal(), cancel_button, insert_button]
                .spacing(Spacing::MD)
                .align_y(Alignment::Center),
        );

        let modal_box = container_widget(content)
            .padding(Spacing::XXL)
            .width(Length::Fixed(Layout::PIN_MODAL_WIDTH))
            .height(Length::Shrink)
            .style(|_theme| CustomContainerStyles::modal());

        container_widget(modal_box)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    /// Kept for compatibility with any direct callers; renders connection telemetry block.
    pub fn build_monitoring_section_from_state(&self, state: &ConfigState) -> Element<'_, Message> {
        if let Some(metrics) = state.metrics() {
            self.build_telemetry_section(metrics)
        } else {
            container_widget(text("")).height(Length::Shrink).into()
        }
    }

    /// Builds the action buttons row: Hero Connect/Disconnect pill on left, Edit + Delete on right.
    pub fn build_action_buttons_from_state(&self, state: &ConfigState) -> Element<'_, Message> {
        let is_editor_open = self.is_editor_open();
        let is_active = state.has_active_instance();
        let is_connected = state.is_connected();
        let is_connecting = matches!(state, ConfigState::Connecting { .. });

        let connection_button = if is_connected {
            let message = if !is_editor_open {
                Some(Message::Instance(InstanceMsg::Disconnect))
            } else {
                None
            };
            let mut btn = button_widget(
                text("Disconnect")
                    .color(ColorPalette::TEXT_PRIMARY)
                    .size(Typography::HEADING),
            )
            .padding([Spacing::MD, Spacing::XXL]);
            if let Some(msg) = message {
                btn = btn.on_press(msg);
            }
            if is_editor_open {
                btn.style(|_theme, _status| CustomButtonStyles::disabled())
                    .into()
            } else {
                btn.style(CustomButtonStyles::hero_disconnect_fn()).into()
            }
        } else if is_connecting {
            Self::styled_button(
                "Cancel Connection",
                Some(Message::Instance(InstanceMsg::CancelConnect)),
                |theme, status| CustomButtonStyles::danger_fn()(theme, status),
            )
        } else if matches!(state, ConfigState::Disconnecting) {
            Self::styled_button("Disconnecting...", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            let message = if !is_editor_open {
                Some(Message::Instance(InstanceMsg::Connect))
            } else {
                None
            };
            let mut btn = button_widget(
                text("Connect")
                    .color(if message.is_some() {
                        ColorPalette::TEXT_PRIMARY
                    } else {
                        ColorPalette::TEXT_MUTED
                    })
                    .size(Typography::HEADING),
            )
            .padding([Spacing::MD, Spacing::XXL]);
            if let Some(msg) = message {
                btn = btn.on_press(msg);
            }
            if is_editor_open {
                btn.style(|_theme, _status| CustomButtonStyles::disabled())
                    .into()
            } else {
                btn.style(CustomButtonStyles::hero_connect_fn()).into()
            }
        };

        let edit_button = if is_editor_open || is_active {
            Self::styled_button("Edit TOML", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                "Edit TOML",
                Some(Message::Editor(EditorMsg::Open)),
                |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
            )
        };

        let delete_button = if is_active || is_editor_open {
            Self::styled_button("Delete", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                "Delete",
                Some(Message::Config(ConfigMsg::Delete)),
                |theme, status| CustomButtonStyles::danger_fn()(theme, status),
            )
        };

        row![
            connection_button,
            space::horizontal(),
            edit_button,
            delete_button
        ]
        .spacing(Spacing::MD)
        .align_y(Alignment::Center)
        .width(Length::Fill)
        .into()
    }

    /// Builds the modern welcome empty state when no configuration is selected.
    pub fn build_no_selection_content(&self) -> Element<'_, Message> {
        let mut contents: Vec<Element<'_, Message>> = vec![
            image_widget(image_widget::Handle::from_bytes(APP_ICON_PNG))
                .width(Length::Fixed(104.0))
                .height(Length::Fixed(104.0))
                .into(),
            text("Turbo VPN")
                .size(Typography::TITLE_LARGE)
                .color(ColorPalette::TEXT_PRIMARY)
                .font(Font {
                    weight: iced::font::Weight::Bold,
                    ..Font::DEFAULT
                })
                .align_x(Horizontal::Center)
                .width(Length::Fill)
                .into(),
            text("Choose a profile from the sidebar or create a new stealth VPN configuration.")
                .size(Typography::BODY)
                .color(ColorPalette::TEXT_SECONDARY)
                .align_x(Horizontal::Center)
                .width(Length::Fill)
                .into(),
        ];

        if !self.load_errors.is_empty() {
            contents.push(
                text("Configuration load errors")
                    .size(Typography::HEADING)
                    .color(ColorPalette::ERROR)
                    .align_x(Horizontal::Center)
                    .width(Length::Fill)
                    .into(),
            );

            for err in &self.load_errors {
                contents.push(
                    text(err)
                        .size(Typography::SMALL)
                        .color(ColorPalette::ERROR)
                        .align_x(Horizontal::Center)
                        .width(Length::Fill)
                        .into(),
                );
            }
        }

        container_widget(
            column(contents)
                .spacing(Spacing::LG)
                .width(Length::Fill)
                .align_x(Horizontal::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into()
    }
}

/// Renders a boolean config flag as `on`/`off`.
fn on_off(enabled: bool) -> &'static str {
    if enabled {
        "on"
    } else {
        "off"
    }
}

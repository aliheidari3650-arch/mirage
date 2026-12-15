use iced::alignment::Horizontal;
use iced::highlighter::Theme as HighlighterTheme;
use iced::widget::container::Style as ContainerStyle;
use iced::widget::{
    button as button_widget, container as container_widget, text_input as text_input_widget,
};
use iced::widget::{column, opaque, row, scrollable, stack, text, text_editor};
use iced::{border, Alignment, Background, Border, Element, Font, Length};

use super::app::MirageGui;
use super::styles::{
    BorderRadius, ColorPalette, CustomButtonStyles, CustomContainerStyles, CustomTextInputStyle,
    Layout, Spacing, Typography,
};
use super::types::Message;
use super::types::{
    ConfigEntry, ConfigMsg, ConfigState, ConfirmAction, ConfirmMsg, EditorMsg, InstanceMsg, PinMsg,
};
use super::utils::{format_bytes, format_duration, format_host_port, tunnel_address_fields};
use crate::ipc::ConnectionMetrics;

impl MirageGui {
    /// Returns true if the editor modal is currently open.
    fn is_editor_open(&self) -> bool {
        self.editor_state.is_some()
    }

    /// Helper function to build a styled button with consistent styling and optional message handling.
    ///
    /// # Parameters
    /// - `label`: The text label for the button
    /// - `message`: Optional message to attach (if None, button will be disabled)
    /// - `style_fn`: The style function to apply to the button
    ///
    /// # Returns
    /// A properly styled button Element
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

    /// Builds the confirmation modal overlay.
    ///
    /// This creates a centered modal dialog with a title, message, and Confirm/Cancel buttons.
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

        // Title
        let title = text(&confirmation_state.title)
            .size(Typography::TITLE)
            .color(ColorPalette::TEXT_PRIMARY);

        // Message (fixed width so long validation/pin texts wrap instead of
        // stretching the modal beyond the window)
        let message = text(&confirmation_state.message)
            .size(Typography::BODY)
            .color(ColorPalette::TEXT_SECONDARY)
            .width(Length::Fixed(Layout::PIN_MODAL_WIDTH));

        // Action buttons: a Dismiss dialog is informational, so it gets a
        // neutral "OK" instead of the destructive "Confirm".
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

        // Modal content
        let modal_content = column![title, message, button_row]
            .spacing(Spacing::XL)
            .width(Length::Shrink)
            .height(Length::Shrink)
            .align_x(Alignment::Center);

        // Modal container with styling - smaller than editor modal
        let modal_box = container_widget(modal_content)
            .padding(Spacing::XL)
            .width(Length::Shrink)
            .height(Length::Shrink)
            .style(|_theme| ContainerStyle {
                background: Some(Background::Color(ColorPalette::BACKGROUND_PRIMARY)),
                border: Border {
                    color: ColorPalette::BORDER_LIGHT,
                    width: 1.0,
                    radius: border::Radius::from(BorderRadius::LARGE),
                },
                ..ContainerStyle::default()
            });

        // Backdrop to block interaction with content behind
        let backdrop = opaque(
            container_widget(text(""))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|_theme| ContainerStyle {
                    background: Some(Background::Color(ColorPalette::BACKDROP_OVERLAY)),
                    ..ContainerStyle::default()
                }),
        );

        // Center the modal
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

    /// Builds the editor modal overlay.
    ///
    /// This creates a centered modal dialog with the text editor and action buttons.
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

        // Text editor with TOML syntax highlighting
        let editor = text_editor(&editor_state.content)
            .height(Length::Fill)
            .on_action(|action| Message::Editor(EditorMsg::Action(action)))
            .highlight("toml", HighlighterTheme::SolarizedDark)
            .font(Font::MONOSPACE);

        // Header with title
        let header = text(format!("Editing: {}", editor_state.config_name))
            .size(Typography::HEADING)
            .color(ColorPalette::TEXT_PRIMARY);

        // Action buttons - matching main window style
        let save_button = Self::styled_button(
            "Save",
            Some(Message::Editor(EditorMsg::Save)),
            |theme, status| CustomButtonStyles::primary_fn()(theme, status),
        );

        let cancel_button = Self::styled_button(
            "Cancel",
            Some(Message::Editor(EditorMsg::Close)),
            |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
        );

        let button_row = row![cancel_button, save_button]
            .spacing(Spacing::MD)
            .align_y(Alignment::Center);

        let header_row = row![header, button_row]
            .spacing(Spacing::MD)
            .align_y(Alignment::Center)
            .width(Length::Fill);

        // Modal content
        let modal_content = column![header_row, editor]
            .spacing(Spacing::MD)
            .width(Length::Fill)
            .height(Length::Fill);

        // Modal container with styling
        let modal_box = container_widget(modal_content)
            .padding(Spacing::XXL)
            .width(Length::Fixed(Layout::EDITOR_WIDTH))
            .height(Length::Fixed(Layout::EDITOR_HEIGHT))
            .style(|_theme| ContainerStyle {
                background: Some(Background::Color(ColorPalette::BACKGROUND_PRIMARY)),
                border: Border {
                    color: ColorPalette::BORDER_LIGHT,
                    width: 1.0,
                    radius: border::Radius::from(BorderRadius::LARGE),
                },
                ..ContainerStyle::default()
            });

        // Center the modal
        container_widget(modal_box)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    /// Builds the left panel containing configuration selection and new config button.
    pub fn build_config_selection_panel(&self) -> Element<'_, Message> {
        let config_buttons = self.build_config_button_list();
        let new_config_button = self.build_new_config_button();

        container_widget(
            column![config_buttons, new_config_button]
                .spacing(Spacing::BUTTON_V)
                .height(Length::Fill)
                .clip(false),
        )
        .width(Length::FillPortion(1))
        .height(Length::Fill)
        .padding(Spacing::MD)
        .style(|_theme| CustomContainerStyles::panel())
        .into()
    }

    /// Builds the scrollable list of configuration buttons.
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

    /// Builds a single configuration selection button.
    pub fn build_config_button<'a>(&self, name: &'a str) -> Element<'a, Message> {
        let is_editor_open = self.is_editor_open();

        // Check if any config has an active instance
        let has_active_instance = self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance());

        let mut btn = button_widget(
            text(name)
                .color(ColorPalette::TEXT_PRIMARY)
                .size(Typography::BODY),
        )
        .width(Length::Fill)
        .padding([Spacing::BUTTON_V, Spacing::MD]);

        // Only allow selection if editor is closed AND no config is active
        if !is_editor_open && !has_active_instance {
            btn = btn.on_press(Message::Config(ConfigMsg::Selected(name.to_string())));
        }

        let is_selected = self.selected_config.as_ref() == Some(&name.to_string());

        // Style based on selection state, but show disabled for non-selected when locked
        if is_selected {
            btn.style(CustomButtonStyles::selected_fn())
        } else if is_editor_open || has_active_instance {
            // Disable non-selected buttons when editor is open or any config is active
            btn.style(|_theme, _status| CustomButtonStyles::disabled())
        } else {
            btn.style(CustomButtonStyles::secondary_fn())
        }
        .into()
    }

    /// Builds the "New Configuration" button.
    pub fn build_new_config_button(&self) -> Element<'_, Message> {
        let is_editor_open = self.is_editor_open();
        let has_active_instance = self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance());

        let mut btn = button_widget(
            text("+")
                .color(ColorPalette::TEXT_PRIMARY)
                .size(Typography::ICON_LARGE)
                .center()
                .width(Length::Fill),
        )
        .width(Length::Fill)
        .padding([Spacing::BUTTON_V, Spacing::MD]);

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

    /// Builds the right panel containing configuration details and controls.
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
            .width(Length::FillPortion(3))
            .height(Length::Fill)
            .padding(Spacing::MD)
            .style(|_theme| CustomContainerStyles::panel())
            .into()
    }

    /// Builds the content for when a configuration is selected.
    pub fn build_selected_config_content<'a>(
        &'a self,
        entry: &'a ConfigEntry,
    ) -> Element<'a, Message> {
        let name_input = self.build_config_name_input(entry);
        let config_view = self.build_config_view_section(entry);
        let pin_section = self.build_pin_section(entry);
        let monitoring_section = self.build_monitoring_section_from_state(&entry.state);
        let action_buttons = self.build_action_buttons_from_state(&entry.state);

        scrollable(
            column![
                container_widget(name_input).height(Length::Shrink),
                container_widget(config_view).height(Length::Shrink),
                container_widget(pin_section).height(Length::Shrink),
                container_widget(monitoring_section).height(Length::Shrink),
                container_widget(action_buttons).height(Length::Shrink)
            ]
            .spacing(Spacing::MD),
        )
        .height(Length::Fill)
        .into()
    }

    /// Builds the configuration name input field.
    pub fn build_config_name_input(&self, entry: &ConfigEntry) -> Element<'_, Message> {
        let is_editor_open = self.is_editor_open();
        let has_active_instance = self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance());

        let mut input = text_input_widget("Configuration name", &entry.config.name)
            .padding([Spacing::BUTTON_V, Spacing::MD])
            .size(Typography::BODY);

        if !is_editor_open && !has_active_instance {
            input = input
                .on_input(|s| Message::Config(ConfigMsg::NameChanged(s)))
                .on_submit(Message::Config(ConfigMsg::NameSaved));
        }

        input.style(CustomTextInputStyle::default_fn()).into()
    }

    /// Builds the configuration view section with read-only fields.
    ///
    /// Shows protocols (tcp/udp/websocket/grpc), the per-protocol CDN opt-in,
    /// the camouflage mode, how many server pins are configured (never their
    /// values) and any exact load/validation error.
    pub fn build_config_view_section(&self, entry: &ConfigEntry) -> Element<'_, Message> {
        let mut fields: Vec<Element<'_, Message>> = Vec::new();

        if let Some(ref config) = entry.parsed {
            let protocols_display = config
                .transport
                .protocols
                .iter()
                .map(|protocol| protocol.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            let cdn_display = format!(
                "websocket: {}, grpc: {}",
                on_off(config.transport.websocket.cdn),
                on_off(config.transport.grpc.cdn)
            );

            let pins_display = match config.camouflage.server_pins.len() {
                0 => "None configured".to_string(),
                1 => "1 pin configured".to_string(),
                count => format!("{count} pins configured"),
            };

            let routes_display = if config.network.routes.is_empty() {
                "None".to_string()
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
                "None".to_string()
            } else {
                config
                    .network
                    .dns_servers
                    .iter()
                    .map(|dns| dns.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };

            fields.extend([
                self.build_owned_config_field(
                    "Server".to_string(),
                    format_host_port(&config.server.host, config.server.port),
                ),
                self.build_owned_config_field(
                    "Username".to_string(),
                    config.authentication.username.clone(),
                ),
                self.build_owned_config_field("Protocols".to_string(), protocols_display),
                self.build_owned_config_field("CDN".to_string(), cdn_display),
                self.build_owned_config_field(
                    "Camouflage mode".to_string(),
                    config.camouflage.mode.clone(),
                ),
                self.build_owned_config_field(
                    "Camouflage SNI".to_string(),
                    config.camouflage.target_sni.clone(),
                ),
                // Never show the secret itself, only whether it is set.
                self.build_owned_config_field(
                    "Camouflage secret".to_string(),
                    if config.camouflage.secret.is_some() {
                        "Configured".to_string()
                    } else {
                        "Not configured".to_string()
                    },
                ),
                self.build_owned_config_field("Server pins".to_string(), pins_display),
                self.build_owned_config_field("Routes".to_string(), routes_display),
                self.build_owned_config_field("DNS Servers".to_string(), dns_servers_display),
            ]);
        } else {
            fields.push(
                text("Configuration could not be loaded")
                    .size(Typography::BODY)
                    .color(ColorPalette::ERROR)
                    .into(),
            );
        }

        // The exact error from mirage's loader/validate (validation errors
        // are shown next to the parsed fields, which stay visible).
        if let Some(error) = &entry.parse_error {
            fields.push(
                text(error.clone())
                    .size(Typography::CAPTION)
                    .color(ColorPalette::ERROR)
                    .into(),
            );
        }

        container_widget(
            column![
                text("Configuration")
                    .size(Typography::HEADING)
                    .color(ColorPalette::TEXT_PRIMARY),
                column(fields).spacing(Spacing::MD)
            ]
            .spacing(Spacing::LG)
            .height(Length::Shrink),
        )
        .padding(Spacing::MD)
        .width(Length::Fill)
        .height(Length::Shrink)
        .style(|_theme| ContainerStyle {
            background: Some(Background::Color(ColorPalette::BACKGROUND_TERTIARY)),
            border: Border {
                color: ColorPalette::BORDER_LIGHT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            ..ContainerStyle::default()
        })
        .into()
    }

    /// Builds a single configuration field display with owned strings.
    pub fn build_owned_config_field(&self, label: String, value: String) -> Element<'_, Message> {
        column![
            text(label)
                .size(Typography::CAPTION)
                .color(ColorPalette::TEXT_SECONDARY),
            text(value)
                .size(Typography::BODY)
                .color(ColorPalette::TEXT_PRIMARY)
        ]
        .spacing(Spacing::XS)
        .into()
    }

    /// Builds the server pin management section (fetch / paste).
    ///
    /// Pin values are never displayed here: the config view only shows how
    /// many are configured.
    pub fn build_pin_section(&self, entry: &ConfigEntry) -> Element<'_, Message> {
        let busy = self.is_editor_open()
            || self.pin_paste_state.is_some()
            || self.pin_fetch_in_flight
            || entry.state.has_active_instance();

        let fetch_button = if busy || entry.parsed.is_none() {
            Self::styled_button("Fetch server pin", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                "Fetch server pin",
                Some(Message::Pin(PinMsg::Fetch)),
                |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
            )
        };

        let paste_button = if busy {
            Self::styled_button("Paste pin", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                "Paste pin",
                Some(Message::Pin(PinMsg::PasteOpen)),
                |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
            )
        };

        container_widget(
            column![
                text("Server pin")
                    .size(Typography::HEADING)
                    .color(ColorPalette::TEXT_PRIMARY),
                text(
                    "Pins are public key hashes, not secrets. Fetch one from the server or \
                     paste one printed by `mirage pin --cert`."
                )
                .size(Typography::CAPTION)
                .color(ColorPalette::TEXT_SECONDARY),
                row![fetch_button, paste_button].spacing(Spacing::MD),
            ]
            .spacing(Spacing::SM)
            .height(Length::Shrink),
        )
        .padding(Spacing::MD)
        .width(Length::Fill)
        .height(Length::Shrink)
        .style(|_theme| ContainerStyle {
            background: Some(Background::Color(ColorPalette::BACKGROUND_TERTIARY)),
            border: Border {
                color: ColorPalette::BORDER_LIGHT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            ..ContainerStyle::default()
        })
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
            "Insert",
            Some(Message::Pin(PinMsg::PasteConfirm)),
            |theme, status| CustomButtonStyles::primary_fn()(theme, status),
        );

        let mut content = column![
            text(format!("Paste pin into {}", state.config_name))
                .size(Typography::TITLE)
                .color(ColorPalette::TEXT_PRIMARY),
            text("The pin is validated before it is inserted into camouflage.server_pins.")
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
            row![cancel_button, insert_button]
                .spacing(Spacing::MD)
                .align_y(Alignment::Center),
        );

        let modal_box = container_widget(content)
            .padding(Spacing::XL)
            .width(Length::Fixed(Layout::PIN_MODAL_WIDTH))
            .height(Length::Shrink)
            .style(|_theme| ContainerStyle {
                background: Some(Background::Color(ColorPalette::BACKGROUND_PRIMARY)),
                border: Border {
                    color: ColorPalette::BORDER_LIGHT,
                    width: 1.0,
                    radius: border::Radius::from(BorderRadius::LARGE),
                },
                ..ContainerStyle::default()
            });

        container_widget(modal_box)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    /// Builds the monitoring section from the ConfigState.
    pub fn build_monitoring_section_from_state(&self, state: &ConfigState) -> Element<'_, Message> {
        let (status_text, status_color, container_style, metrics) = match state {
            ConfigState::Idle => (
                "Disconnected".to_string(),
                ColorPalette::TEXT_SECONDARY,
                CustomContainerStyles::status_section(),
                None,
            ),
            ConfigState::Connecting { .. } => (
                "Connecting...".to_string(),
                ColorPalette::WARNING,
                CustomContainerStyles::status_section(),
                None,
            ),
            ConfigState::Connected { metrics, .. } => (
                "Connected".to_string(),
                ColorPalette::SUCCESS,
                CustomContainerStyles::status_connected(),
                metrics.as_ref(),
            ),
            ConfigState::Disconnecting => (
                "Disconnecting...".to_string(),
                ColorPalette::WARNING,
                CustomContainerStyles::status_section(),
                None,
            ),
            ConfigState::Error { error } => (
                error.to_string(),
                ColorPalette::ERROR,
                CustomContainerStyles::status_error(),
                None,
            ),
        };

        let mut content = vec![
            text("Connection Status")
                .size(Typography::HEADING)
                .color(ColorPalette::TEXT_PRIMARY)
                .into(),
            text(status_text)
                .size(Typography::BODY)
                .color(status_color)
                .into(),
        ];

        if let Some(metrics) = metrics {
            content.extend([
                container_widget(text(""))
                    .height(Length::Fixed(Spacing::MD))
                    .into(),
                text("Connection Details")
                    .size(Typography::BODY)
                    .color(ColorPalette::TEXT_SECONDARY)
                    .into(),
                self.build_connection_info(metrics),
            ]);
        }

        container_widget(column(content).spacing(Spacing::SM).height(Length::Shrink))
            .style(move |_theme| container_style)
            .padding(Spacing::MD)
            .width(Length::Fill)
            .height(Length::Shrink)
            .into()
    }

    /// Builds the connection information display.
    ///
    /// Tunnel addresses are shown for either IP family: the primary address
    /// (IPv6 on an IPv6-primary server) plus the optional opposite-family
    /// secondary.
    pub fn build_connection_info(&self, metrics: &ConnectionMetrics) -> Element<'_, Message> {
        let mut ip_info = Vec::new();

        for (label, value) in
            tunnel_address_fields(metrics.client_address, metrics.client_address_v6)
        {
            ip_info.push(
                column![
                    text(label.replacen("Tunnel IP", "Client tunnel IP", 1))
                        .size(Typography::CAPTION)
                        .color(ColorPalette::TEXT_SECONDARY),
                    text(value)
                        .size(Typography::BODY)
                        .color(ColorPalette::TEXT_PRIMARY),
                ]
                .spacing(Spacing::XS)
                .into(),
            );
        }

        for (label, value) in
            tunnel_address_fields(metrics.server_address, metrics.server_address_v6)
        {
            ip_info.push(
                column![
                    text(label.replacen("Tunnel IP", "Server tunnel IP", 1))
                        .size(Typography::CAPTION)
                        .color(ColorPalette::TEXT_SECONDARY),
                    text(value)
                        .size(Typography::BODY)
                        .color(ColorPalette::TEXT_PRIMARY),
                ]
                .spacing(Spacing::XS)
                .into(),
            );
        }

        if let Some(protocol) = &metrics.active_protocol {
            ip_info.push(
                column![
                    text("Transport")
                        .size(Typography::CAPTION)
                        .color(ColorPalette::TEXT_SECONDARY),
                    text(protocol.clone())
                        .size(Typography::BODY)
                        .color(ColorPalette::TEXT_PRIMARY),
                ]
                .spacing(Spacing::XS)
                .into(),
            );
        }

        ip_info.push(
            column![
                text("Connected for")
                    .size(Typography::CAPTION)
                    .color(ColorPalette::TEXT_SECONDARY),
                text(format_duration(metrics.connection_duration))
                    .size(Typography::BODY)
                    .color(ColorPalette::TEXT_PRIMARY),
            ]
            .spacing(Spacing::XS)
            .into(),
        );

        let left_column = column(ip_info).spacing(Spacing::XS);

        let right_column = column![
            column![
                text("Upload")
                    .size(Typography::CAPTION)
                    .color(ColorPalette::TEXT_SECONDARY),
                text(format_bytes(metrics.bytes_sent))
                    .size(Typography::BODY)
                    .color(ColorPalette::ACCENT_PRIMARY),
            ]
            .spacing(Spacing::XS),
            column![
                text("Download")
                    .size(Typography::CAPTION)
                    .color(ColorPalette::TEXT_SECONDARY),
                text(format_bytes(metrics.bytes_received))
                    .size(Typography::BODY)
                    .color(ColorPalette::ACCENT_PRIMARY),
            ]
            .spacing(Spacing::XS)
        ]
        .spacing(Spacing::XS);

        row![left_column, right_column]
            .spacing(Spacing::XXXL)
            .width(Length::Fill)
            .into()
    }

    /// Builds the action buttons row based on ConfigState.
    pub fn build_action_buttons_from_state(&self, state: &ConfigState) -> Element<'_, Message> {
        let is_editor_open = self.is_editor_open();
        let is_active = state.has_active_instance();
        let is_connected = state.is_connected();
        let is_connecting = matches!(state, ConfigState::Connecting { .. });

        let connection_button = if is_connected {
            // Connected -> show Disconnect button
            let message = if !is_editor_open {
                Some(Message::Instance(InstanceMsg::Disconnect))
            } else {
                None
            };
            if is_editor_open {
                Self::styled_button("Disconnect", message, |_theme, _status| {
                    CustomButtonStyles::disabled()
                })
            } else {
                Self::styled_button("Disconnect", message, |theme, status| {
                    CustomButtonStyles::primary_fn()(theme, status)
                })
            }
        } else if is_connecting {
            // Connecting -> show Cancel button
            Self::styled_button(
                "Cancel",
                Some(Message::Instance(InstanceMsg::CancelConnect)),
                |theme, status| CustomButtonStyles::danger_fn()(theme, status),
            )
        } else if matches!(state, ConfigState::Disconnecting) {
            // Disconnecting -> show disabled button
            Self::styled_button("Disconnecting...", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            // Idle or Error -> show Connect button
            let message = if !is_editor_open {
                Some(Message::Instance(InstanceMsg::Connect))
            } else {
                None
            };
            if is_editor_open {
                Self::styled_button("Connect", message, |_theme, _status| {
                    CustomButtonStyles::disabled()
                })
            } else {
                Self::styled_button("Connect", message, |theme, status| {
                    CustomButtonStyles::primary_fn()(theme, status)
                })
            }
        };

        // Edit button - disabled when editor is open OR when instance is active
        let edit_button = if is_editor_open || is_active {
            Self::styled_button("Edit", None, |_theme, _status| {
                CustomButtonStyles::disabled()
            })
        } else {
            Self::styled_button(
                "Edit",
                Some(Message::Editor(EditorMsg::Open)),
                |theme, status| CustomButtonStyles::secondary_fn()(theme, status),
            )
        };

        // Delete button - disabled when active or editor open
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

        row![connection_button, edit_button, delete_button]
            .spacing(Spacing::MD)
            .width(Length::Fill)
            .into()
    }

    /// Builds the content shown when no configuration is selected.
    pub fn build_no_selection_content(&self) -> Element<'_, Message> {
        let mut contents: Vec<Element<'_, Message>> = vec![
            text("No configuration selected")
                .size(Typography::TITLE_LARGE)
                .color(ColorPalette::TEXT_SECONDARY)
                .align_x(Horizontal::Center)
                .width(Length::Fill)
                .into(),
            text("Select a configuration from the left panel or create a new one")
                .size(Typography::BODY)
                .color(ColorPalette::TEXT_MUTED)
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
                .spacing(Spacing::MD)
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

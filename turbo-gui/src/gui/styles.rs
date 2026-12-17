use iced::widget::button::{self, Status, Style as ButtonStyle};
use iced::widget::container;
use iced::widget::text_input::{self, Style as TextInputStyle};
use iced::{border, Background, Border, Color, Shadow, Theme, Vector};

/// Typography scale for consistent font sizes across the application.
pub struct Typography;

impl Typography {
    /// Hero brand / empty state heading
    pub const TITLE_LARGE: f32 = 24.0;
    /// Modal and section titles
    pub const TITLE: f32 = 18.0;
    /// Section headers
    pub const HEADING: f32 = 15.0;
    /// Default body text, buttons, inputs
    pub const BODY: f32 = 13.5;
    /// Error details text
    pub const SMALL: f32 = 12.5;
    /// Secondary labels, captions
    pub const CAPTION: f32 = 11.5;
}

/// Spacing scale for consistent padding and margins.
pub struct Spacing;

impl Spacing {
    /// Extra small spacing (3px) - tight label/value pairs
    pub const XS: f32 = 3.0;
    /// Small spacing (6px) - within columns, tight groups
    pub const SM: f32 = 6.0;
    /// Button vertical padding (8px) - modern comfortable click targets
    pub const BUTTON_V: f32 = 8.0;
    /// Medium spacing (10px) - button groups, modal sections
    pub const MD: f32 = 10.0;
    /// Large spacing (14px) - section spacing, button horizontal padding
    pub const LG: f32 = 14.0;
    /// Extra large spacing (18px) - card/modal content padding
    pub const XL: f32 = 18.0;
    /// 2x extra large spacing (22px) - main layout padding
    pub const XXL: f32 = 22.0;
}

/// Layout dimensions for windows and modals.
pub struct Layout;

impl Layout {
    /// Default main window width
    pub const WINDOW_WIDTH: f32 = 980.0;
    /// Default main window height
    pub const WINDOW_HEIGHT: f32 = 680.0;
    /// Minimum resizable window width
    pub const MIN_WINDOW_WIDTH: f32 = 840.0;
    /// Minimum resizable window height
    pub const MIN_WINDOW_HEIGHT: f32 = 600.0;
    /// Editor modal width
    pub const EDITOR_WIDTH: f32 = 760.0;
    /// Editor modal height
    pub const EDITOR_HEIGHT: f32 = 540.0;
    /// Pin paste modal width
    pub const PIN_MODAL_WIDTH: f32 = 560.0;
}

/// Border radius values matching the Apple iOS 18 / macOS Sequoia minimal UI.
pub struct BorderRadius;

impl BorderRadius {
    /// Standard radius for buttons, inputs
    pub const STANDARD: f32 = 12.0;
    /// Card and panel radius
    pub const LARGE: f32 = 20.0;
    /// Hero card & modal radius
    pub const MODAL: f32 = 24.0;
    /// Pill badges and hero action buttons
    pub const PILL: f32 = 999.0;
}

/// Apple Sequoia Dark + Turbo Crimson palette — unified across Desktop, Apple & Android.
pub struct ColorPalette;

impl ColorPalette {
    /// Apple Dark backgrounds (#0B0B0D canvas, #161618 sidebar, #1C1C1E card, #2C2C2E secondary)
    pub const BACKGROUND_CANVAS: Color = Color::from_rgb(0.043, 0.043, 0.051); // #0B0B0D
    pub const BACKGROUND_PRIMARY: Color = Color::from_rgb(0.086, 0.086, 0.094); // #161618
    pub const BACKGROUND_SECONDARY: Color = Color::from_rgb(0.110, 0.110, 0.118); // #1C1C1E
    pub const BACKGROUND_TERTIARY: Color = Color::from_rgb(0.173, 0.173, 0.180); // #2C2C2E

    /// Brand accents (Turbo Crimson #E11D2E)
    pub const ACCENT_PRIMARY: Color = Color::from_rgb(0.882, 0.114, 0.180); // #E11D2E
    pub const ACCENT_SECONDARY: Color = Color::from_rgb(0.933, 0.176, 0.243); // #EE2D3E
    pub const ACCENT_TERTIARY: Color = Color::from_rgb(0.753, 0.090, 0.145); // #C01725
    pub const ACCENT_CYAN: Color = Color::from_rgb(0.882, 0.114, 0.180); // #E11D2E crimson accent
    pub const ACCENT_TINT: Color = Color::from_rgba(0.882, 0.114, 0.180, 0.18);

    /// Text hierarchy (#FFFFFF, #98989F, #6E6E73)
    pub const TEXT_PRIMARY: Color = Color::from_rgb(1.000, 1.000, 1.000); // #FFFFFF
    pub const TEXT_SECONDARY: Color = Color::from_rgb(0.596, 0.596, 0.624); // #98989F
    pub const TEXT_MUTED: Color = Color::from_rgb(0.431, 0.431, 0.451); // #6E6E73

    /// Apple system status colors & soft tints
    pub const SUCCESS: Color = Color::from_rgb(0.204, 0.780, 0.349); // #34C759
    pub const SUCCESS_HOVER: Color = Color::from_rgb(0.165, 0.690, 0.298); // #2AB04C
    pub const SUCCESS_TINT: Color = Color::from_rgba(0.204, 0.780, 0.349, 0.16);
    pub const WARNING: Color = Color::from_rgb(1.000, 0.624, 0.039); // #FF9F0A
    pub const WARNING_TINT: Color = Color::from_rgba(1.000, 0.624, 0.039, 0.18);
    pub const ERROR: Color = Color::from_rgb(1.000, 0.271, 0.227); // #FF453A
    pub const ERROR_TINT: Color = Color::from_rgba(1.000, 0.271, 0.227, 0.18);

    /// Danger button variants
    pub const DANGER_HOVER: Color = Color::from_rgb(0.882, 0.114, 0.180); // #E11D2E
    pub const DANGER_BORDER: Color = Color::from_rgba(1.000, 0.271, 0.227, 0.45);

    /// Modal backdrop overlay
    pub const BACKDROP_OVERLAY: Color = Color::from_rgba(0.0, 0.0, 0.0, 0.65);

    /// Apple hairline borders
    pub const BORDER_LIGHT: Color = Color::from_rgba(1.0, 1.0, 1.0, 0.15);
    pub const BORDER_SUBTLE: Color = Color::from_rgba(1.0, 1.0, 1.0, 0.085);
    pub const BORDER_DARK: Color = Color::from_rgba(1.0, 1.0, 1.0, 0.055);
}

/// Builds the custom Turbo Minimal Dark Iced theme.
pub fn mirage_theme() -> Theme {
    Theme::custom(
        "Turbo Minimal Dark".to_string(),
        iced::theme::Palette {
            background: ColorPalette::BACKGROUND_CANVAS,
            text: ColorPalette::TEXT_PRIMARY,
            primary: ColorPalette::ACCENT_PRIMARY,
            success: ColorPalette::SUCCESS,
            warning: ColorPalette::WARNING,
            danger: ColorPalette::ERROR,
        },
    )
}

/// Custom button styles for the Turbo Minimal theme.
pub struct CustomButtonStyles;

impl CustomButtonStyles {
    /// Primary action button style (Connect, Save, Fetch Pin)
    pub fn primary() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ACCENT_PRIMARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: Color::from_rgba(1.0, 1.0, 1.0, 0.10),
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.882, 0.114, 0.180, 0.30),
                offset: Vector::new(0.0, 4.0),
                blur_radius: 14.0,
            },
            snap: false,
        }
    }

    pub fn primary_hovered() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ACCENT_SECONDARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: Color::from_rgba(1.0, 1.0, 1.0, 0.18),
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.882, 0.114, 0.180, 0.42),
                offset: Vector::new(0.0, 5.0),
                blur_radius: 18.0,
            },
            snap: false,
        }
    }

    pub fn primary_pressed() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ACCENT_TERTIARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::ACCENT_PRIMARY,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }

    /// Pill hero button for primary Connect action (Turbo Crimson #E11D2E)
    pub fn hero_connect() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ACCENT_PRIMARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: Color::from_rgba(1.0, 1.0, 1.0, 0.14),
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.882, 0.114, 0.180, 0.38),
                offset: Vector::new(0.0, 6.0),
                blur_radius: 20.0,
            },
            snap: false,
        }
    }

    pub fn hero_connect_hovered() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ACCENT_SECONDARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: Color::from_rgba(1.0, 1.0, 1.0, 0.22),
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.882, 0.114, 0.180, 0.50),
                offset: Vector::new(0.0, 6.0),
                blur_radius: 24.0,
            },
            snap: false,
        }
    }

    /// Pill hero button when connected (Apple Green #34C759)
    pub fn hero_disconnect() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::SUCCESS)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: Color::from_rgba(1.0, 1.0, 1.0, 0.18),
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.204, 0.780, 0.349, 0.38),
                offset: Vector::new(0.0, 6.0),
                blur_radius: 20.0,
            },
            snap: false,
        }
    }

    pub fn hero_disconnect_hovered() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::SUCCESS_HOVER)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::SUCCESS,
                width: 1.5,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.063, 0.725, 0.506, 0.50),
                offset: Vector::new(0.0, 5.0),
                blur_radius: 20.0,
            },
            snap: false,
        }
    }

    /// Secondary button style (subtle elevated surface)
    pub fn secondary() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_TERTIARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::BORDER_LIGHT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }

    pub fn secondary_hovered() -> button::Style {
        button::Style {
            background: Some(Background::Color(Color::from_rgb(0.155, 0.212, 0.302))),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::ACCENT_CYAN,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, 0.25),
                offset: Vector::new(0.0, 2.0),
                blur_radius: 6.0,
            },
            snap: false,
        }
    }

    pub fn secondary_pressed() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_SECONDARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::ACCENT_PRIMARY,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }

    /// Sidebar tunnel item (unselected)
    pub fn sidebar_item() -> button::Style {
        button::Style {
            background: Some(Background::Color(Color::TRANSPARENT)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: Color::TRANSPARENT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }

    pub fn sidebar_item_hovered() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_SECONDARY)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::BORDER_SUBTLE,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }

    /// Selected sidebar item (subtle tinted highlight + cyan edge)
    pub fn selected() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ACCENT_TINT)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::ACCENT_CYAN,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.220, 0.741, 0.973, 0.16),
                offset: Vector::new(0.0, 2.0),
                blur_radius: 8.0,
            },
            snap: false,
        }
    }

    /// Subtle danger button style (Delete / Cancel)
    pub fn danger() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::ERROR_TINT)),
            text_color: ColorPalette::ERROR,
            border: Border {
                color: ColorPalette::DANGER_BORDER,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }

    pub fn danger_hovered() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::DANGER_HOVER)),
            text_color: ColorPalette::TEXT_PRIMARY,
            border: Border {
                color: ColorPalette::ERROR,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.937, 0.267, 0.267, 0.35),
                offset: Vector::new(0.0, 3.0),
                blur_radius: 10.0,
            },
            snap: false,
        }
    }

    /// Disabled button style
    pub fn disabled() -> button::Style {
        button::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_PRIMARY)),
            text_color: ColorPalette::TEXT_MUTED,
            border: Border {
                color: ColorPalette::BORDER_DARK,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }
}

/// Custom container styles for the Mirage Obsidian theme.
pub struct CustomContainerStyles;

impl CustomContainerStyles {
    /// Root window canvas
    pub fn canvas() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_CANVAS)),
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            ..container::Style::default()
        }
    }

    /// Main sidebar / workspace panel container style
    pub fn panel() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_PRIMARY)),
            border: Border {
                color: ColorPalette::BORDER_SUBTLE,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::LARGE),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, 0.35),
                offset: Vector::new(0.0, 6.0),
                blur_radius: 18.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }

    /// Elevated inner card style (Config grid, Pin card, Metric tile)
    pub fn card() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_SECONDARY)),
            border: Border {
                color: ColorPalette::BORDER_SUBTLE,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::LARGE),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, 0.22),
                offset: Vector::new(0.0, 2.0),
                blur_radius: 8.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }

    /// Inner stat / field tile inside a card
    pub fn metric_tile() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_TERTIARY)),
            border: Border {
                color: ColorPalette::BORDER_SUBTLE,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            ..container::Style::default()
        }
    }

    /// Status section container style (Idle / Neutral)
    pub fn status_section() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_SECONDARY)),
            border: Border {
                color: ColorPalette::BORDER_LIGHT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::MODAL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, 0.28),
                offset: Vector::new(0.0, 4.0),
                blur_radius: 14.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }

    /// Connecting / transitioning status highlight
    pub fn status_connecting() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::WARNING_TINT)),
            border: Border {
                color: ColorPalette::WARNING,
                width: 1.5,
                radius: border::Radius::from(BorderRadius::MODAL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.961, 0.620, 0.043, 0.18),
                offset: Vector::new(0.0, 4.0),
                blur_radius: 16.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }

    /// Connected status highlight
    pub fn status_connected() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::SUCCESS_TINT)),
            border: Border {
                color: ColorPalette::SUCCESS,
                width: 1.5,
                radius: border::Radius::from(BorderRadius::MODAL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.063, 0.725, 0.506, 0.24),
                offset: Vector::new(0.0, 4.0),
                blur_radius: 18.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }

    /// Error status highlight
    pub fn status_error() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::ERROR_TINT)),
            border: Border {
                color: ColorPalette::ERROR,
                width: 1.5,
                radius: border::Radius::from(BorderRadius::MODAL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.937, 0.267, 0.267, 0.22),
                offset: Vector::new(0.0, 4.0),
                blur_radius: 16.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }

    /// Status pill badge
    pub fn badge(bg: Color, border_color: Color) -> container::Style {
        container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::PILL),
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            ..container::Style::default()
        }
    }

    /// Modal dialog container style
    pub fn modal() -> container::Style {
        container::Style {
            background: Some(Background::Color(ColorPalette::BACKGROUND_PRIMARY)),
            border: Border {
                color: ColorPalette::BORDER_LIGHT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::MODAL),
            },
            shadow: Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, 0.60),
                offset: Vector::new(0.0, 12.0),
                blur_radius: 32.0,
            },
            text_color: Some(ColorPalette::TEXT_PRIMARY),
            snap: false,
        }
    }
}

/// Custom text input style for the Mirage Obsidian theme.
pub struct CustomTextInputStyle;

impl CustomTextInputStyle {
    pub fn base() -> text_input::Style {
        text_input::Style {
            background: Background::Color(ColorPalette::BACKGROUND_TERTIARY),
            border: Border {
                color: ColorPalette::BORDER_LIGHT,
                width: 1.0,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            icon: ColorPalette::TEXT_SECONDARY,
            placeholder: ColorPalette::TEXT_MUTED,
            value: ColorPalette::TEXT_PRIMARY,
            selection: ColorPalette::ACCENT_PRIMARY,
        }
    }

    pub fn focused() -> text_input::Style {
        text_input::Style {
            background: Background::Color(ColorPalette::BACKGROUND_TERTIARY),
            border: Border {
                color: ColorPalette::ACCENT_CYAN,
                width: 1.5,
                radius: border::Radius::from(BorderRadius::STANDARD),
            },
            icon: ColorPalette::ACCENT_CYAN,
            placeholder: ColorPalette::TEXT_MUTED,
            value: ColorPalette::TEXT_PRIMARY,
            selection: ColorPalette::ACCENT_PRIMARY,
        }
    }
}

/// Style function types for iced components
impl CustomButtonStyles {
    pub fn primary_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, status| match status {
            Status::Active => Self::primary(),
            Status::Hovered => Self::primary_hovered(),
            Status::Pressed => Self::primary_pressed(),
            Status::Disabled => Self::disabled(),
        }
    }

    pub fn hero_connect_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, status| match status {
            Status::Active => Self::hero_connect(),
            Status::Hovered => Self::hero_connect_hovered(),
            Status::Pressed => Self::primary_pressed(),
            Status::Disabled => Self::disabled(),
        }
    }

    pub fn hero_disconnect_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, status| match status {
            Status::Active => Self::hero_disconnect(),
            Status::Hovered => Self::hero_disconnect_hovered(),
            Status::Pressed => Self::hero_disconnect(),
            Status::Disabled => Self::disabled(),
        }
    }

    pub fn secondary_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, status| match status {
            Status::Active => Self::secondary(),
            Status::Hovered => Self::secondary_hovered(),
            Status::Pressed => Self::secondary_pressed(),
            Status::Disabled => Self::disabled(),
        }
    }

    pub fn sidebar_item_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, status| match status {
            Status::Active => Self::sidebar_item(),
            Status::Hovered => Self::sidebar_item_hovered(),
            Status::Pressed => Self::selected(),
            Status::Disabled => Self::disabled(),
        }
    }

    pub fn selected_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, _status| Self::selected()
    }

    pub fn danger_fn() -> impl Fn(&Theme, Status) -> ButtonStyle {
        |_theme, status| match status {
            Status::Active | Status::Pressed => Self::danger(),
            Status::Hovered => Self::danger_hovered(),
            Status::Disabled => Self::disabled(),
        }
    }
}

impl CustomTextInputStyle {
    pub fn default_fn() -> impl Fn(&Theme, text_input::Status) -> TextInputStyle {
        |_theme, status| match status {
            text_input::Status::Active
            | text_input::Status::Hovered
            | text_input::Status::Disabled => Self::base(),
            text_input::Status::Focused { .. } => Self::focused(),
        }
    }
}

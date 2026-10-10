//! Binary Ninja plugin adding support for Android Dex files.

use binaryninja::architecture::register_architecture;
use binaryninja::custom_binary_view::register_view_type;
use binaryninja::logger::Logger;
use log::LevelFilter;

mod arch;
mod dex;
mod encoding;
mod lift;
mod registry;
mod view;

use arch::Smali;
use view::DexViewType;

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "C" fn CorePluginInit() -> bool {
    Logger::new("dexninja").with_level(LevelFilter::Info).init();

    register_architecture("Smali", |custom_handle, handle| {
        Smali::new(handle, custom_handle)
    });

    register_view_type("Dex", "Android Dex file", |view_type| DexViewType {
        view_type,
    });

    true
}

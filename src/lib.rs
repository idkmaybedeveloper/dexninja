//! Binary Ninja plugin adding support for Android Dex files.

use binaryninja::architecture::register_architecture;
use binaryninja::binary_view::register_binary_view_type;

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
    register_architecture("Smali", |custom_handle, handle| {
        Smali::new(handle, custom_handle)
    });

    register_binary_view_type(DexViewType);

    true
}

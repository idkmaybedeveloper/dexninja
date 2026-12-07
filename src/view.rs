//! Dex binary view: lays out functions, symbols and try/catch comments.
use std::sync::Arc;

use binaryninja::architecture::{ArchitectureExt, CoreArchitecture};
use binaryninja::binary_view::{
    BinaryView, BinaryViewBase, CustomBinaryView, CustomBinaryViewType,
};
use binaryninja::logger::{BnLogLevel, bn_log_with_session};
use binaryninja::section::{SectionBuilder, Semantics};
use binaryninja::segment::{SegmentBuilder, SegmentFlags};
use binaryninja::symbol::{SymbolBuilder, SymbolType};

use crate::dex::{self, DexFile};
use crate::registry;

const DEX_MAGICS: [&[u8]; 4] = [b"dex\n039\0", b"dex\n038\0", b"dex\n037\0", b"dex\n035\0"];

fn is_dex(data: &BinaryView) -> bool {
    let mut buf = [0u8; 8];
    if data.read(&mut buf, 0) != 8 {
        return false;
    }
    DEX_MAGICS.iter().any(|m| buf == *m)
}

pub struct DexViewType;

impl CustomBinaryViewType for DexViewType {
    type CustomBinaryView = DexView;
    const NAME: &'static str = "Dex";
    const LONG_NAME: &'static str = "Android Dex file";

    fn is_valid_for(&self, data: &BinaryView) -> bool {
        is_dex(data)
    }

    fn create_binary_view(&self, data: &BinaryView) -> Result<DexView, ()> {
        let len = data.len();
        let raw = data.read_vec(0, len as usize);
        let df = dex::parse(raw).map_err(|e| {
            bn_log_with_session(
                data.file().session_id(),
                "dexninja",
                BnLogLevel::ErrorLog,
                &e.to_string(),
            );
        })?;
        Ok(DexView {
            df: Arc::new(df),
            len,
        })
    }
}

pub struct DexView {
    df: Arc<DexFile>,
    len: u64,
}

impl BinaryViewBase for DexView {
    fn default_endianness(&self) -> binaryninja::Endianness {
        binaryninja::Endianness::LittleEndian
    }

    fn address_size(&self) -> usize {
        4
    }
}

impl CustomBinaryView for DexView {
    fn initialize(&mut self, view: &BinaryView) -> bool {
        let file = view.file();
        let Some(arch) = CoreArchitecture::by_name("Smali") else {
            bn_log_with_session(
                file.session_id(),
                "dexninja",
                BnLogLevel::ErrorLog,
                "Smali architecture not registered",
            );
            return false;
        };
        view.set_default_arch(&arch);
        let platform = arch.standalone_platform();
        if let Some(platform) = &platform {
            view.set_default_platform(platform);
        }

        view.add_segment(
            SegmentBuilder::new(0..self.len)
                .parent_backing(0..self.len)
                .flags(
                    SegmentFlags::new()
                        .readable(true)
                        .executable(true)
                        .contains_code(true)
                        .contains_data(true),
                )
                .is_auto(true),
        );

        let df = &self.df;
        for class in &df.classes {
            for method in class
                .direct_methods
                .iter()
                .chain(class.virtual_methods.iter())
            {
                let Some(code) = &method.code else { continue };
                let off = code.insns_off;
                let name = df.method_signature(method.method_idx, method.access_flags);

                view.add_section(
                    SectionBuilder::new(
                        format!("code_{off:x}"),
                        off..off + code.insns_size as u64 * 2,
                    )
                    .semantics(Semantics::ReadOnlyCode)
                    .is_auto(true),
                );

                view.define_auto_symbol(
                    &SymbolBuilder::new(SymbolType::Function, name, off).create(),
                );

                if let Some(platform) = &platform {
                    view.add_auto_function_with_platform(off, platform);
                }

                for t in &code.tries {
                    let start = off + t.start_addr as u64 * 2;
                    let end = start + t.insn_count as u64 * 2;
                    view.set_comment_at(start, &format!(":try_start_{:x}", t.start_addr));
                    view.set_comment_at(
                        end,
                        &format!(
                            ":try_end_{:x}\n{}",
                            t.start_addr + t.insn_count as u32,
                            t.handler
                        ),
                    );
                }
            }
        }

        registry::insert_current(file.file_path(), Arc::clone(df));
        true
    }
}

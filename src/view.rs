//! Dex binary view: lays out functions, symbols and try/catch comments.
use std::sync::Arc;

use binaryninja::architecture::{ArchitectureExt, CoreArchitecture};
use binaryninja::binary_view::{BinaryView, BinaryViewBase, BinaryViewExt, Result};
use binaryninja::custom_binary_view::{
    BinaryViewType, BinaryViewTypeBase, CustomBinaryView, CustomBinaryViewType, CustomView,
    CustomViewBuilder,
};
use binaryninja::rc::Ref;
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

pub struct DexArgs {
    df: Arc<DexFile>,
    len: u64,
}

pub struct DexViewType {
    pub view_type: BinaryViewType,
}

impl AsRef<BinaryViewType> for DexViewType {
    fn as_ref(&self) -> &BinaryViewType {
        &self.view_type
    }
}

impl BinaryViewTypeBase for DexViewType {
    fn is_valid_for(&self, data: &BinaryView) -> bool {
        is_dex(data)
    }
}

impl CustomBinaryViewType for DexViewType {
    fn create_custom_view<'builder>(
        &self,
        data: &BinaryView,
        builder: CustomViewBuilder<'builder, Self>,
    ) -> Result<CustomView<'builder>> {
        let len = data.len();
        let raw = data.read_vec(0, len as usize);
        let df = dex::parse(raw).map_err(|e| log::error!("dexninja: {e}"))?;
        builder.create::<DexView>(
            data,
            DexArgs {
                df: Arc::new(df),
                len,
            },
        )
    }
}

pub struct DexView {
    inner: Ref<BinaryView>,
    df: Arc<DexFile>,
    len: u64,
}

impl AsRef<BinaryView> for DexView {
    fn as_ref(&self) -> &BinaryView {
        &self.inner
    }
}

impl BinaryViewBase for DexView {
    fn entry_point(&self) -> u64 {
        0
    }

    fn default_endianness(&self) -> binaryninja::Endianness {
        binaryninja::Endianness::LittleEndian
    }

    fn address_size(&self) -> usize {
        4
    }
}

unsafe impl CustomBinaryView for DexView {
    type Args = DexArgs;

    fn new(handle: &BinaryView, args: &Self::Args) -> Result<Self> {
        Ok(Self {
            inner: handle.to_owned(),
            df: args.df.clone(),
            len: args.len,
        })
    }

    fn init(&mut self, _args: Self::Args) -> Result<()> {
        let Some(arch) = CoreArchitecture::by_name("Smali") else {
            log::error!("dexninja: Smali architecture not registered");
            return Err(());
        };
        self.set_default_arch(&arch);
        let platform = arch.standalone_platform();
        if let Some(platform) = &platform {
            self.set_default_platform(platform);
        }

        // identity-map the whole file so file offsets are addresses
        self.add_segment(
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

        let df = self.df.clone();
        for class in &df.classes {
            for method in class
                .direct_methods
                .iter()
                .chain(class.virtual_methods.iter())
            {
                let Some(code) = &method.code else { continue };
                let off = code.insns_off;
                let name = df.method_signature(method.method_idx, method.access_flags);

                self.add_section(
                    SectionBuilder::new(
                        format!("code_{off:x}"),
                        off..off + code.insns_size as u64 * 2,
                    )
                    .semantics(Semantics::ReadOnlyCode)
                    .is_auto(true),
                );

                self.define_auto_symbol(
                    &SymbolBuilder::new(SymbolType::Function, name, off).create(),
                );

                if let Some(platform) = &platform {
                    self.add_auto_function_ext(off, platform, None);
                }

                for t in &code.tries {
                    let start = off + t.start_addr as u64 * 2;
                    let end = start + t.insn_count as u64 * 2;
                    self.set_comment_at(start, &format!(":try_start_{:x}", t.start_addr));
                    self.set_comment_at(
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

        registry::insert_current(self.file().filename(), df);
        Ok(())
    }
}

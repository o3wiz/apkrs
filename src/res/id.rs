use std::fmt;

#[derive(Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Default)]
pub struct ResId(pub u32);

impl ResId {
    pub const NULL: ResId = ResId(0);

    #[inline]
    pub const fn of(id: u32) -> Self {
        Self(id)
    }

    #[inline]
    pub const fn from_parts(pkg_id: u8, type_id: u8, entry_id: u16) -> Self {
        Self(((pkg_id as u32) << 24) | ((type_id as u32) << 16) | (entry_id as u32))
    }

    #[inline]
    pub const fn pkg_id(self) -> u8 {
        ((self.0 >> 24) & 0xFF) as u8
    }

    #[inline]
    pub const fn type_id(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }

    #[inline]
    pub const fn entry_id(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    #[inline]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for ResId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08x}", self.0)
    }
}

impl fmt::Debug for ResId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08x}", self.0)
    }
}

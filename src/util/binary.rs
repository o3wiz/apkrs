use std::io::{self, ErrorKind};

/// Zero-copy little-endian / big-endian binary reader over a byte slice.
#[derive(Clone, Copy)]
pub struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    pub fn jump_to(&mut self, pos: usize) -> io::Result<()> {
        if pos > self.data.len() {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "jump past EOF"));
        }
        self.pos = pos;
        Ok(())
    }

    #[inline]
    pub fn skip(&mut self, n: usize) -> io::Result<usize> {
        let target = self
            .pos
            .checked_add(n)
            .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "skip overflow"))?;
        if target > self.data.len() {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "skip past EOF"));
        }
        self.pos = target;
        Ok(n)
    }

    #[inline]
    pub fn read_bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "read_bytes overflow"))?;
        if end > self.data.len() {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "unexpected EOF"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    #[inline]
    pub fn read_u8(&mut self) -> io::Result<u8> {
        if self.pos >= self.data.len() {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "unexpected EOF"));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    pub fn read_bool(&mut self) -> io::Result<bool> {
        Ok(self.read_u8()? != 0)
    }

    #[inline]
    pub fn read_u16_le(&mut self) -> io::Result<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn read_i16_le(&mut self) -> io::Result<i16> {
        let b = self.read_bytes(2)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn read_u32_le(&mut self) -> io::Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_i32_le(&mut self) -> io::Result<i32> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_u64_le(&mut self) -> io::Result<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    #[inline]
    pub fn read_u32_be(&mut self) -> io::Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_i32_be(&mut self) -> io::Result<i32> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a fixed-length NUL-terminated UTF-16LE string (`char_count` UTF-16 code units).
    pub fn read_utf16_fixed(&mut self, char_count: usize) -> io::Result<String> {
        let bytes = self.read_bytes(char_count * 2)?;
        let mut units = Vec::with_capacity(char_count.min(64));
        for chunk in bytes.as_chunks::<2>().0 {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        Ok(String::from_utf16_lossy(&units))
    }

    /// Reads a fixed-length NUL-terminated ASCII string.
    pub fn read_ascii_fixed(&mut self, len: usize) -> io::Result<String> {
        let bytes = self.read_bytes(len)?;
        let actual_len = bytes.iter().position(|&b| b == 0).unwrap_or(len);
        let mut s = String::with_capacity(actual_len);
        for &b in &bytes[..actual_len] {
            s.push(b as char);
        }
        Ok(s)
    }

    /// Reads `count` little-endian i32s into a Vec.
    pub fn read_i32_vec_le(&mut self, count: usize) -> io::Result<Vec<i32>> {
        let bytes = self.read_bytes(count * 4)?;
        let mut out = Vec::with_capacity(count);
        for chunk in bytes.as_chunks::<4>().0 {
            out.push(i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(out)
    }

    /// Reads `count` big-endian i32s into a Vec.
    pub fn read_i32_vec_be(&mut self, count: usize) -> io::Result<Vec<i32>> {
        let bytes = self.read_bytes(count * 4)?;
        let mut out = Vec::with_capacity(count);
        for chunk in bytes.as_chunks::<4>().0 {
            out.push(i32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(out)
    }
}

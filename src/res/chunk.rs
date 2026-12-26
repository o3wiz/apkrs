use std::io;

use crate::util::binary::ByteReader;

pub const RES_CHUNK_HEADER_SIZE: usize = 8;

pub const RES_NULL_TYPE: u16 = 0x0000;
pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const RES_TABLE_TYPE: u16 = 0x0002;
pub const RES_XML_TYPE: u16 = 0x0003;

// Chunk types in RES_XML_TYPE
pub const RES_XML_FIRST_CHUNK_TYPE: u16 = 0x0100;
pub const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub const RES_XML_CDATA_TYPE: u16 = 0x0104;
pub const RES_XML_LAST_CHUNK_TYPE: u16 = 0x017F;
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

// Chunk types in RES_TABLE_TYPE
pub const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
pub const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
pub const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;
pub const RES_TABLE_LIBRARY_TYPE: u16 = 0x0203;
pub const RES_TABLE_OVERLAYABLE_TYPE: u16 = 0x0204;
pub const RES_TABLE_OVERLAYABLE_POLICY_TYPE: u16 = 0x0205;
pub const RES_TABLE_STAGED_ALIAS_TYPE: u16 = 0x0206;
pub const RES_TABLE_FLAGGED: u16 = 0x0207;
pub const RES_TABLE_FLAG_LIST: u16 = 0x0208;

#[derive(Debug, Clone, Copy)]
pub struct ResChunkHeader {
    pub chunk_type: u16,
    pub header_size: u16,
    pub size: u32,
}

impl ResChunkHeader {
    #[inline]
    pub fn read(reader: &mut ByteReader<'_>) -> io::Result<Self> {
        let chunk_type = reader.read_u16_le()?;
        let header_size = reader.read_u16_le()?;
        let size = reader.read_u32_le()?;
        Ok(Self {
            chunk_type,
            header_size,
            size,
        })
    }

    pub fn name_of(chunk_type: u16) -> String {
        match chunk_type {
            RES_NULL_TYPE => "RES_NULL_TYPE".to_string(),
            RES_STRING_POOL_TYPE => "RES_STRING_POOL_TYPE".to_string(),
            RES_TABLE_TYPE => "RES_TABLE_TYPE".to_string(),
            RES_XML_TYPE => "RES_XML_TYPE".to_string(),
            RES_XML_START_NAMESPACE_TYPE => "RES_XML_START_NAMESPACE_TYPE".to_string(),
            RES_XML_END_NAMESPACE_TYPE => "RES_XML_END_NAMESPACE_TYPE".to_string(),
            RES_XML_START_ELEMENT_TYPE => "RES_XML_START_ELEMENT_TYPE".to_string(),
            RES_XML_END_ELEMENT_TYPE => "RES_XML_END_ELEMENT_TYPE".to_string(),
            RES_XML_CDATA_TYPE => "RES_XML_CDATA_TYPE".to_string(),
            RES_XML_RESOURCE_MAP_TYPE => "RES_XML_RESOURCE_MAP_TYPE".to_string(),
            RES_TABLE_PACKAGE_TYPE => "RES_TABLE_PACKAGE_TYPE".to_string(),
            RES_TABLE_TYPE_TYPE => "RES_TABLE_TYPE_TYPE".to_string(),
            RES_TABLE_TYPE_SPEC_TYPE => "RES_TABLE_TYPE_SPEC_TYPE".to_string(),
            RES_TABLE_LIBRARY_TYPE => "RES_TABLE_LIBRARY_TYPE".to_string(),
            RES_TABLE_OVERLAYABLE_TYPE => "RES_TABLE_OVERLAYABLE_TYPE".to_string(),
            RES_TABLE_OVERLAYABLE_POLICY_TYPE => "RES_TABLE_OVERLAYABLE_POLICY_TYPE".to_string(),
            RES_TABLE_STAGED_ALIAS_TYPE => "RES_TABLE_STAGED_ALIAS_TYPE".to_string(),
            RES_TABLE_FLAGGED => "RES_TABLE_FLAGGED".to_string(),
            RES_TABLE_FLAG_LIST => "RES_TABLE_FLAG_LIST".to_string(),
            other => format!("0x{other:04x}"),
        }
    }
}

/// Zero-copy chunk pull parser matching `ResChunkPullParser.java`.
pub struct ResChunkPullParser {
    limit_end: usize,
    chunk_offset: usize,
    chunk_header: Option<ResChunkHeader>,
    ended: bool,
}

impl ResChunkPullParser {
    pub fn new(start: usize, size: usize, total_len: usize) -> Self {
        Self {
            limit_end: start.saturating_add(size).min(total_len),
            chunk_offset: start,
            chunk_header: None,
            ended: false,
        }
    }

    pub fn new_unbounded(reader: &ByteReader<'_>) -> Self {
        Self {
            limit_end: reader.len(),
            chunk_offset: reader.position(),
            chunk_header: None,
            ended: false,
        }
    }

    #[inline]
    pub fn is_chunk(&self) -> bool {
        self.chunk_header.is_some()
    }

    #[inline]
    pub fn chunk_start(&self) -> usize {
        self.chunk_offset
    }

    #[inline]
    pub fn chunk_type(&self) -> u16 {
        self.chunk_header.unwrap().chunk_type
    }

    #[inline]
    pub fn chunk_name(&self) -> String {
        ResChunkHeader::name_of(self.chunk_type())
    }

    #[inline]
    pub fn chunk_size(&self) -> usize {
        self.chunk_header.unwrap().size as usize
    }

    #[inline]
    pub fn chunk_end(&self) -> usize {
        self.chunk_offset.saturating_add(self.chunk_size())
    }

    #[inline]
    pub fn header_size(&self) -> usize {
        self.chunk_header.unwrap().header_size as usize
    }

    #[inline]
    pub fn header_end(&self) -> usize {
        self.chunk_offset.saturating_add(self.header_size())
    }

    #[inline]
    pub fn data_size(&self) -> usize {
        self.chunk_size().saturating_sub(self.header_size())
    }

    pub fn next(&mut self, reader: &mut ByteReader<'_>) -> io::Result<bool> {
        if self.ended {
            return Ok(false);
        }
        if self.chunk_header.is_some() {
            self.skip_chunk(reader)?;
            self.chunk_header = None;
        }
        if reader.position() >= self.limit_end || reader.remaining() < RES_CHUNK_HEADER_SIZE {
            self.ended = true;
            return Ok(false);
        }
        self.chunk_offset = reader.position();
        let header = match ResChunkHeader::read(reader) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                self.ended = true;
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        if (header.header_size as usize) < RES_CHUNK_HEADER_SIZE
            || (header.size as usize) < (header.header_size as usize)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Invalid chunk header: type=0x{:04x}, headerSize={}, size={}",
                    header.chunk_type, header.header_size, header.size
                ),
            ));
        }
        self.chunk_header = Some(header);
        Ok(true)
    }

    pub fn skip_chunk(&self, reader: &mut ByteReader<'_>) -> io::Result<usize> {
        let pos = reader.position();
        let end = self.chunk_end();
        if pos == end {
            return Ok(0);
        }
        if pos > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Stream advanced past chunk end.",
            ));
        }
        let delta = end - pos;
        reader.skip(delta)
    }

    pub fn skip_header(&self, reader: &mut ByteReader<'_>) -> io::Result<usize> {
        let pos = reader.position();
        let end = self.header_end();
        if pos == end {
            return Ok(0);
        }
        if pos > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Stream advanced past chunk header end.",
            ));
        }
        let delta = end - pos;
        reader.skip(delta)
    }
}

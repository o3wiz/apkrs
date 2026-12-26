use std::io::Cursor;

use crate::error::{ApktoolError, Result};
use crate::res::data::{LayoutBounds, NinePatchData};
use crate::util::binary::ByteReader;

/// Pure-Rust 9-patch PNG decoder matching `ResNinePatchStreamDecoder.java`.
/// Zero JVM/AWT ImageIO overhead!
pub fn decode_nine_patch(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }

    // Locate npTc chunk first (fails fast with NinePatchNotFound if raw PNG).
    let np = find_nine_patch_data(data)?;
    let lb = find_layout_bounds(data).ok();

    let mut decoder = png::Decoder::new(Cursor::new(data));
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder
        .read_info()
        .map_err(|e| ApktoolError::msg(format!("Invalid PNG image: {e}")))?;

    let mut src_buf = vec![0u8; reader.output_buffer_size().unwrap_or(0)];
    let info = reader
        .next_frame(&mut src_buf)
        .map_err(|e| ApktoolError::msg(format!("Failed to decode PNG frame: {e}")))?;

    let w = info.width as usize;
    let h = info.height as usize;
    let dst_w = w + 2;
    let dst_h = h + 2;
    let mut dst = vec![0u8; dst_w * dst_h * 4];

    // Copy src pixels into dst at offset (1, 1) as RGBA8.
    let src_bytes = &src_buf[..info.buffer_size()];
    match info.color_type {
        png::ColorType::Rgba => {
            for y in 0..h {
                let src_row = &src_bytes[y * w * 4..(y + 1) * w * 4];
                let dst_start = ((y + 1) * dst_w + 1) * 4;
                dst[dst_start..dst_start + w * 4].copy_from_slice(src_row);
            }
        }
        png::ColorType::Rgb => {
            for y in 0..h {
                for x in 0..w {
                    let s = (y * w + x) * 3;
                    let d = ((y + 1) * dst_w + (x + 1)) * 4;
                    dst[d] = src_bytes[s];
                    dst[d + 1] = src_bytes[s + 1];
                    dst[d + 2] = src_bytes[s + 2];
                    dst[d + 3] = 0xFF;
                }
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for y in 0..h {
                for x in 0..w {
                    let s = (y * w + x) * 2;
                    let g = src_bytes[s];
                    let a = src_bytes[s + 1];
                    let d = ((y + 1) * dst_w + (x + 1)) * 4;
                    dst[d] = g;
                    dst[d + 1] = g;
                    dst[d + 2] = g;
                    dst[d + 3] = a;
                }
            }
        }
        png::ColorType::Grayscale => {
            for y in 0..h {
                for x in 0..w {
                    let g = src_bytes[y * w + x];
                    let d = ((y + 1) * dst_w + (x + 1)) * 4;
                    dst[d] = g;
                    dst[d + 1] = g;
                    dst[d + 2] = g;
                    dst[d + 3] = 0xFF;
                }
            }
        }
        other => {
            return Err(ApktoolError::msg(format!(
                "Unsupported decoded PNG color type: {:?}",
                other
            )));
        }
    }

    let wi = w as i32;
    let hi = h as i32;

    // Padding ticks (bottom & right borders)
    draw_h_line(
        &mut dst,
        dst_w,
        dst_h,
        hi + 1,
        np.padding_left + 1,
        wi - np.padding_right,
        NinePatchData::COLOR_TICK,
    );
    draw_v_line(
        &mut dst,
        dst_w,
        dst_h,
        wi + 1,
        np.padding_top + 1,
        hi - np.padding_bottom,
        NinePatchData::COLOR_TICK,
    );

    // Stretch ticks (top & left borders)
    if np.x_divs.is_empty() {
        draw_h_line(&mut dst, dst_w, dst_h, 0, 1, wi, NinePatchData::COLOR_TICK);
    } else {
        for pair in np.x_divs.as_chunks::<2>().0 {
            draw_h_line(
                &mut dst,
                dst_w,
                dst_h,
                0,
                pair[0] + 1,
                pair[1],
                NinePatchData::COLOR_TICK,
            );
        }
    }

    if np.y_divs.is_empty() {
        draw_v_line(&mut dst, dst_w, dst_h, 0, 1, hi, NinePatchData::COLOR_TICK);
    } else {
        for pair in np.y_divs.as_chunks::<2>().0 {
            draw_v_line(
                &mut dst,
                dst_w,
                dst_h,
                0,
                pair[0] + 1,
                pair[1],
                NinePatchData::COLOR_TICK,
            );
        }
    }

    // Optional optical / layout bounds (red ticks on bottom & right borders)
    if let Some(lb) = lb {
        for i in 0..lb.left {
            set_pixel(
                &mut dst,
                dst_w,
                dst_h,
                1 + i,
                hi + 1,
                LayoutBounds::COLOR_TICK,
            );
        }
        for i in 0..lb.right {
            set_pixel(
                &mut dst,
                dst_w,
                dst_h,
                wi - i,
                hi + 1,
                LayoutBounds::COLOR_TICK,
            );
        }
        for i in 0..lb.top {
            set_pixel(
                &mut dst,
                dst_w,
                dst_h,
                wi + 1,
                1 + i,
                LayoutBounds::COLOR_TICK,
            );
        }
        for i in 0..lb.bottom {
            set_pixel(
                &mut dst,
                dst_w,
                dst_h,
                wi + 1,
                hi - i,
                LayoutBounds::COLOR_TICK,
            );
        }
    }

    // Encode RGBA8 PNG using fast compression for high throughput.
    let mut out = Vec::with_capacity(data.len() + 256);
    {
        let mut encoder = png::Encoder::new(&mut out, dst_w as u32, dst_h as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| ApktoolError::msg(format!("Failed to write PNG header: {e}")))?;
        writer
            .write_image_data(&dst)
            .map_err(|e| ApktoolError::msg(format!("Failed to encode PNG data: {e}")))?;
    }
    Ok(out)
}

#[inline]
fn set_pixel(buf: &mut [u8], w: usize, h: usize, x: i32, y: i32, rgba: [u8; 4]) {
    if x >= 0 && y >= 0 && (x as usize) < w && (y as usize) < h {
        let idx = ((y as usize) * w + (x as usize)) * 4;
        buf[idx..idx + 4].copy_from_slice(&rgba);
    }
}

fn draw_h_line(buf: &mut [u8], w: usize, h: usize, y: i32, x1: i32, x2: i32, rgba: [u8; 4]) {
    if x1 <= x2 {
        for x in x1..=x2 {
            set_pixel(buf, w, h, x, y, rgba);
        }
    }
}

fn draw_v_line(buf: &mut [u8], w: usize, h: usize, x: i32, y1: i32, y2: i32, rgba: [u8; 4]) {
    if y1 <= y2 {
        for y in y1..=y2 {
            set_pixel(buf, w, h, x, y, rgba);
        }
    }
}

fn find_nine_patch_data(data: &[u8]) -> Result<NinePatchData> {
    let mut reader = ByteReader::new(data);
    find_chunk(&mut reader, NinePatchData::MAGIC)?;
    NinePatchData::read(&mut reader)
        .map_err(|e| ApktoolError::msg(format!("Invalid npTc chunk: {e}")))
}

fn find_layout_bounds(data: &[u8]) -> Result<LayoutBounds> {
    let mut reader = ByteReader::new(data);
    find_chunk(&mut reader, LayoutBounds::MAGIC)?;
    LayoutBounds::read(&mut reader)
        .map_err(|e| ApktoolError::msg(format!("Invalid npLb chunk: {e}")))
}

fn find_chunk(reader: &mut ByteReader<'_>, magic: u32) -> Result<()> {
    if reader.len() < 8 {
        return Err(ApktoolError::NinePatchNotFound);
    }
    reader.skip(8)?;
    loop {
        if reader.remaining() < 8 {
            return Err(ApktoolError::NinePatchNotFound);
        }
        let size = reader.read_u32_be()? as usize;
        let chunk_magic = reader.read_u32_be()?;
        if chunk_magic == magic {
            return Ok(());
        }
        let skip_len = size.saturating_add(4);
        if reader.remaining() < skip_len {
            return Err(ApktoolError::NinePatchNotFound);
        }
        reader.skip(skip_len)?;
    }
}

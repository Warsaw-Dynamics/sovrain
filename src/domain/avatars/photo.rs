//! An uploaded JPEG or PNG turned into the stored 256 × 256 JPEG avatar (Java org/avatars/PhotoImage).

use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::imageops::{self, FilterType};
use image::{DynamicImage, ImageDecoder, ImageReader, Rgb, RgbImage};

const MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
const SIZE: u32 = 256;
const MAX_PIXELS: u64 = 40_000_000;
// ponytail: decodes at full size (Java subsamples to ~1024 px): up to 160 MB per photo for a moment, an 8-bit
// RGBA 40 MP image; lower it if nodes run short of memory.
const MAX_DECODED_BYTES: u64 = 160 * 1024 * 1024;
const QUALITY: u8 = 85;

/// The square JPEG, or the message the user sees when the file is not a photo we take.
pub fn to_avatar(upload: &[u8]) -> Result<Vec<u8>, String> {
    if upload.is_empty() {
        return Err("Choose a photo to upload.".into());
    }
    if upload.len() > MAX_UPLOAD_BYTES {
        return Err(format!("The photo is {} KB; the limit is 2 MB.", upload.len() / 1024));
    }
    if !(is_jpeg(upload) || is_png(upload)) {
        return Err("Upload a JPEG or PNG photo.".into());
    }
    let unreadable = |_| "The photo could not be read.".to_string();
    let (width, height) = reader(upload)?.into_dimensions().map_err(unreadable)?;
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(format!("The photo is {width} × {height} pixels; the limit is 40 megapixels."));
    }
    let mut decoder = reader(upload)?.into_decoder().map_err(unreadable)?;
    if decoder.total_bytes() > MAX_DECODED_BYTES {
        return Err(format!(
            "The photo is {width} × {height} pixels at 16 bits per channel; save it with 8 bits per channel."
        ));
    }
    let orientation = decoder.orientation().map_err(unreadable)?;
    let image = DynamicImage::from_decoder(decoder).map_err(unreadable)?;
    let mut avatar = DynamicImage::ImageRgb8(square(&image));
    avatar.apply_orientation(orientation);
    jpeg(&avatar.to_rgb8())
}

/// Why stored bytes are not an avatar [`to_avatar`] made, for checking imported backups.
pub fn problem(stored: &[u8]) -> Option<String> {
    if stored.is_empty() {
        return Some("the photo is empty".into());
    }
    if stored.len() > MAX_UPLOAD_BYTES {
        return Some(format!("the photo is {} bytes; the limit is {MAX_UPLOAD_BYTES}", stored.len()));
    }
    (!is_jpeg(stored)).then(|| "the photo is not a JPEG".into())
}

fn is_jpeg(b: &[u8]) -> bool {
    b.len() > 3 && b.starts_with(&[0xff, 0xd8, 0xff])
}

fn is_png(b: &[u8]) -> bool {
    b.len() > 8 && b.starts_with(b"\x89PNG")
}

fn reader(upload: &[u8]) -> Result<ImageReader<Cursor<&[u8]>>, String> {
    ImageReader::new(Cursor::new(upload))
        .with_guessed_format()
        .map_err(|_| "The photo could not be read.".to_string())
}

/// The centre square, scaled to 256 px on white: a transparent PNG would otherwise turn black in the JPEG.
fn square(source: &DynamicImage) -> RgbImage {
    let side = source.width().min(source.height());
    let (x, y) = ((source.width() - side) / 2, (source.height() - side) / 2);
    let scaled = imageops::resize(&*imageops::crop_imm(source, x, y, side, side), SIZE, SIZE, FilterType::CatmullRom);
    RgbImage::from_fn(SIZE, SIZE, |px, py| {
        let [r, g, b, a] = scaled.get_pixel(px, py).0;
        let on_white = |c: u8| ((u16::from(c) * u16::from(a) + 255 * (255 - u16::from(a))) / 255) as u8;
        Rgb([on_white(r), on_white(g), on_white(b)])
    })
}

fn jpeg(image: &RgbImage) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, QUALITY)
        .encode_image(image)
        .map_err(|e| format!("The photo could not be saved: {e}"))?;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use image::{ImageFormat, RgbaImage};

    pub fn png(width: u32, height: u32) -> Vec<u8> {
        encode(DynamicImage::ImageRgba8(RgbaImage::new(width, height)), ImageFormat::Png)
    }

    fn encode(image: DynamicImage, format: ImageFormat) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        image.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    fn dimensions(jpeg: &[u8]) -> (u32, u32) {
        let image = image::load_from_memory(jpeg).unwrap();
        (image.width(), image.height())
    }

    #[test]
    fn should_crop_a_rectangle_to_a_256_pixel_square_jpeg() {
        // given
        let upload = png(600, 300);

        // when
        let avatar = to_avatar(&upload).unwrap();

        // then
        assert_eq!(dimensions(&avatar), (256, 256));
        assert_eq!(problem(&avatar), None);
    }

    #[test]
    fn should_reject_a_gif() {
        // given
        let upload = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();

        // when / then
        assert_eq!(to_avatar(&upload).unwrap_err(), "Upload a JPEG or PNG photo.");
    }

    #[test]
    fn should_reject_a_file_over_two_megabytes() {
        // given
        let upload = vec![0u8; MAX_UPLOAD_BYTES + 1];

        // when / then
        assert!(to_avatar(&upload).unwrap_err().contains("the limit is 2 MB"));
    }

    #[test]
    fn should_reject_a_png_declaring_a_huge_canvas_before_decoding_it() {
        // given a small file whose header claims 50 000 × 50 000 pixels
        let mut upload = png(1, 1);
        upload[16..20].copy_from_slice(&50_000u32.to_be_bytes());
        upload[20..24].copy_from_slice(&50_000u32.to_be_bytes());
        let crc = crc32(&upload[12..29]);
        upload[29..33].copy_from_slice(&crc.to_be_bytes());

        // when / then
        assert!(to_avatar(&upload).unwrap_err().contains("50000 × 50000 pixels"));
    }

    #[test]
    fn should_reject_a_16_bit_png_too_large_to_decode() {
        // given 5000 × 5000 pixels: under 40 megapixels, but 200 MB decoded at 8 bytes a pixel
        let mut upload = encode(DynamicImage::ImageRgba16(image::ImageBuffer::new(1, 1)), ImageFormat::Png);
        upload[16..20].copy_from_slice(&5_000u32.to_be_bytes());
        upload[20..24].copy_from_slice(&5_000u32.to_be_bytes());
        let crc = crc32(&upload[12..29]);
        upload[29..33].copy_from_slice(&crc.to_be_bytes());

        // when / then
        assert!(to_avatar(&upload).unwrap_err().contains("16 bits per channel"));
    }

    #[test]
    fn should_reject_stored_bytes_that_are_not_a_jpeg() {
        // when / then
        assert_eq!(problem(&png(2, 2)).as_deref(), Some("the photo is not a JPEG"));
    }

    #[test]
    fn should_turn_a_phone_jpeg_upright_by_its_exif_orientation() {
        // given a 40 × 20 JPEG whose EXIF says "rotate 90° clockwise to view", with the left half white
        let mut source = RgbImage::new(40, 20);
        for (x, _, pixel) in source.enumerate_pixels_mut() {
            *pixel = if x < 20 { Rgb([255, 255, 255]) } else { Rgb([0, 0, 0]) };
        }
        let upload = with_exif_orientation(&encode(DynamicImage::ImageRgb8(source), ImageFormat::Jpeg), 6);

        // when
        let avatar = image::load_from_memory(&to_avatar(&upload).unwrap()).unwrap().to_rgb8();

        // then the white half is on top
        assert!(avatar.get_pixel(128, 40).0[0] > 200);
        assert!(avatar.get_pixel(128, 215).0[0] < 50);
    }

    /// A big-endian EXIF APP1 segment with one IFD entry, Orientation, right after the SOI marker.
    fn with_exif_orientation(jpeg: &[u8], orientation: u16) -> Vec<u8> {
        let mut app1 = vec![0xff, 0xe1, 0, 34];
        app1.extend_from_slice(b"Exif\0\0MM\0\x2a\0\0\0\x08\0\x01");
        app1.extend_from_slice(&[0x01, 0x12, 0, 3, 0, 0, 0, 1]);
        app1.extend_from_slice(&orientation.to_be_bytes());
        app1.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        [&jpeg[..2], &app1, &jpeg[2..]].concat()
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffff_u32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }
}

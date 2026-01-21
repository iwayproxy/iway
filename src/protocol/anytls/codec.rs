use crate::protocol::anytls::frame::{Command, Frame, HEADER_OVERHEAD_SIZE};
use bytes::{BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

/// Frame codec for encoding and decoding AnyTLS frames
pub struct FrameCodec;

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        use bytes::Buf;

        // Need at least header size to decode
        if src.len() < HEADER_OVERHEAD_SIZE {
            tracing::trace!(
                "[FrameCodec] decode: Not enough data for header (have {}, need {})",
                src.len(),
                HEADER_OVERHEAD_SIZE
            );
            return Ok(None);
        }

        // Save position before parsing header
        let before_header = src.len();

        // Save first few bytes for debugging
        let header_preview = if src.len() >= 20 {
            format!("{:?}", &src[..20])
        } else {
            format!("{:?}", &src[..])
        };

        // Parse header WITHOUT consuming bytes (use peek methods)
        // We'll only consume them if we have enough payload
        let mut header_reader = &src[..HEADER_OVERHEAD_SIZE];
        let cmd_byte = header_reader.get_u8();
        let cmd = Command::from(cmd_byte);
        let stream_id = header_reader.get_u32();
        let data_len = header_reader.get_u16() as usize;

        tracing::debug!(
            "[FrameCodec] decode: Parsing header (buffer had {} bytes, preview: {})",
            before_header,
            header_preview
        );
        tracing::debug!(
            "[FrameCodec] decode: Parsed header cmd={:?} (byte={}), stream_id={}, data_len={}",
            cmd,
            cmd_byte,
            stream_id,
            data_len
        );

        // Check if we have enough data (header + payload)
        let total_needed = HEADER_OVERHEAD_SIZE + data_len;
        if src.len() < total_needed {
            tracing::debug!(
                "[FrameCodec] decode: Not enough data for complete frame (have {}, need {})",
                src.len(),
                total_needed
            );
            // Reserve space for the remaining data
            src.reserve(total_needed - src.len());
            return Ok(None);
        }

        // Now consume the header and payload
        src.advance(HEADER_OVERHEAD_SIZE);

        // Extract data
        let data = if data_len > 0 {
            src.split_to(data_len).freeze()
        } else {
            Bytes::new()
        };

        tracing::debug!(
            "[FrameCodec] decode: Successfully decoded frame cmd={:?}, stream_id={}, data_len={}",
            cmd,
            stream_id,
            data_len
        );

        Ok(Some(Frame {
            cmd,
            stream_id,
            data,
        }))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Frame, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let data_len = item.data.len();

        // Reserve space: header + data
        dst.reserve(HEADER_OVERHEAD_SIZE + data_len);

        // Write header
        dst.put_u8(item.cmd.into());
        dst.put_u32(item.stream_id);
        dst.put_u16(data_len as u16);

        // Write data
        if !item.data.is_empty() {
            dst.extend_from_slice(&item.data);
        }

        Ok(())
    }
}

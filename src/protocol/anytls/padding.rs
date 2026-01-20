use anyhow::Result;
use bytes::BytesMut;
use std::collections::HashMap;
use crate::protocol::anytls::frame::Frame;
use crate::protocol::anytls::frame::CommandType;

#[allow(dead_code)]
#[derive(Clone)]
pub struct PaddingSegment {
    pub min: usize,
    pub max: usize,
    pub check: bool,
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct PaddingScheme {
    pub stop: Option<usize>,
    pub map: HashMap<u64, Vec<PaddingSegment>>,
}

impl PaddingScheme {
    pub fn parse(txt: &str) -> Result<Self> {
        let mut stop: Option<usize> = None;
        let mut map: HashMap<u64, Vec<PaddingSegment>> = HashMap::new();

        for line in txt.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("stop=") {
                if let Ok(n) = rest.trim().parse::<usize>() {
                    stop = Some(n);
                }
                continue;
            }

            if let Some(eq_pos) = line.find('=') {
                let (key, val) = line.split_at(eq_pos);
                let key = key.trim();
                let val = &val[1..];
                if let Ok(packet_idx) = key.parse::<u64>() {
                    let mut segs = Vec::new();
                    for part in val.split(',') {
                        let part = part.trim();
                        if part.is_empty() {
                            continue;
                        }
                        let mut check = false;
                        let mut rng = part;
                        if rng.ends_with('c') || rng.ends_with('C') {
                            check = true;
                            rng = &rng[..rng.len() - 1];
                        }
                        if let Some(dash) = rng.find('-') {
                            let (a, b) = rng.split_at(dash);
                            let a = a.trim().parse::<usize>().unwrap_or(0);
                            let b = b[1..].trim().parse::<usize>().unwrap_or(a);
                            segs.push(PaddingSegment { min: a, max: b, check });
                        } else if let Ok(v) = rng.parse::<usize>() {
                            segs.push(PaddingSegment { min: v, max: v, check });
                        }
                    }
                    if !segs.is_empty() {
                        map.insert(packet_idx, segs);
                    }
                }
            }
        }

        Ok(Self { stop, map })
    }

    #[allow(dead_code)]
    pub fn frames_for_packet(&self, packet_idx: u64) -> Result<Vec<BytesMut>> {
        let mut out = Vec::new();
        if let Some(segs) = self.map.get(&packet_idx) {
            for seg in segs.iter() {
                let len = seg.min;
                if len == 0 {
                    continue;
                }
                let data = vec![0u8; len];
                let f = Frame { command: CommandType::Waste, stream_id: 0, data };
                let mut b = BytesMut::new();
                f.write_to(&mut b);
                out.push(b);
            }
        }
        Ok(out)
    }

    pub fn frames_for_packet_with_rng(&self, packet_idx: u64, rng: &mut XorShift64) -> Result<Vec<BytesMut>> {
        let mut out = Vec::new();
        if let Some(stop) = self.stop {
            if (packet_idx as usize) > stop {
                return Ok(out);
            }
        }

        if let Some(segs) = self.map.get(&packet_idx) {
            for seg in segs.iter() {
                let len = if seg.max > seg.min { rng.gen_range(seg.min, seg.max) } else { seg.min };
                if len == 0 { continue }
                let data = vec![0u8; len];
                let f = Frame { command: CommandType::Waste, stream_id: 0, data };
                let mut b = BytesMut::new();
                f.write_to(&mut b);
                out.push(b);
            }
        }
        Ok(out)
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct XorShift64(u64);

impl XorShift64 {
    pub fn new(seed: u64) -> Self {
        let s = if seed == 0 { 0xdeadbeefcafebabe } else { seed };
        Self(s)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x.wrapping_shl(13);
        x ^= x.wrapping_shr(7);
        x ^= x.wrapping_shl(17);
        self.0 = x;
        x
    }

    pub fn gen_range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo { return lo }
        let r = self.next_u64();
        let range = (hi - lo + 1) as u64;
        (lo as u64 + (r % range)) as usize
    }
}

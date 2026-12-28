//! A bounds-checked reader for the big-endian numbers and vectors of TLS
//! messages. It holds what is left to read.

#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn left(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(taken)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.array().map(|[b]| b)
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    pub fn u24(&mut self) -> Option<usize> {
        self.array()
            .map(|[hi, mid, lo]| u32::from_be_bytes([0, hi, mid, lo]) as usize)
    }
    /// Reads a u8-length-prefixed vector.
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n.into())
    }
    /// Reads a u16-length-prefixed vector.
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n.into())
    }
    /// The u16-length-prefixed vector that is all there is left.
    pub fn only_vec16(mut self) -> Option<&'a [u8]> {
        self.vec16().filter(|_| self.is_empty())
    }
}

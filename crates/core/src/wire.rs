use crate::Error;

pub(crate) struct Reader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) offset: usize,
}
impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(Error("truncated_bundle"))?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or(Error("truncated_bundle"))?;
        self.offset = end;
        Ok(result)
    }
    pub(crate) fn u16(&mut self) -> Result<usize, Error> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
    pub(crate) fn u32(&mut self) -> Result<usize, Error> {
        let b = self.take(4)?;
        usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .map_err(|_| Error("bundle_limit"))
    }
}

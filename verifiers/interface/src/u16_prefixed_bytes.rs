use {
    core::{marker::PhantomData, mem::MaybeUninit},
    wincode::{
        ReadResult, SchemaRead, SchemaWrite, WriteError, WriteResult,
        config::ConfigCore,
        io::{Reader, Writer},
    },
};

/// Borrowed bytes with a `u16` little-endian length prefix.
///
/// Use as the schema for a `&[u8]` field with `#[wincode(with = "U16PrefixedBytes<'a>")]`.
/// Writing (and sizing) bytes longer than `u16::MAX` fails.
///
/// `wincode` has no built-in schema for this. A plain `&[u8]` field borrows, but uses the length
/// encoding of the whole config (a `u64` by default) rather than one chosen per field.
/// `containers::Vec<u8, Len>` takes a custom length type, but decodes into an owned `Vec`.
/// Verifiers built with `no_allocator!` (such as the Ed25519 verifier) cannot allocate, and the
/// programmatic signer program has only a 32 KB bump heap.
pub struct U16PrefixedBytes<'a>(PhantomData<&'a [u8]>);

/// Length prefix of `src`, or an error if it does not fit in a `u16`.
#[inline]
fn prefix(src: &[u8]) -> WriteResult<u16> {
    u16::try_from(src.len()).map_err(|_| WriteError::Custom("byte length exceeds u16::MAX"))
}

// SAFETY: `size_of` returns exactly the number of bytes `write` writes, and both fail for the same
// inputs. `TYPE_META` is the default `Dynamic`.
unsafe impl<'a, C: ConfigCore> SchemaWrite<C> for U16PrefixedBytes<'a> {
    type Src = &'a [u8];

    #[inline]
    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        usize::from(prefix(src)?)
            .checked_add(size_of::<u16>())
            .ok_or(WriteError::Custom("byte length overflows usize"))
    }

    #[inline]
    fn write(mut writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        writer.write(&prefix(src)?.to_le_bytes())?;
        writer.write(src)?;
        Ok(())
    }
}

// SAFETY: `read` initializes `dst` on success, and `TYPE_META` is the default `Dynamic`.
unsafe impl<'de, C: ConfigCore> SchemaRead<'de, C> for U16PrefixedBytes<'de> {
    type Dst = &'de [u8];

    #[inline]
    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let len = u16::from_le_bytes(reader.take_array()?);
        dst.write(reader.take_borrowed(usize::from(len))?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::U16PrefixedBytes,
        alloc::{vec, vec::Vec},
        test_case::test_case,
        wincode::{SchemaRead, SchemaWrite},
    };

    #[derive(Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
    struct Prefixed<'a> {
        #[wincode(with = "U16PrefixedBytes<'a>")]
        bytes: &'a [u8],
    }

    #[test_case(0; "empty")]
    #[test_case(1; "one byte")]
    #[test_case(64; "ed25519 signature")]
    #[test_case(u16::MAX as usize; "max length")]
    fn round_trips(len: usize) {
        let bytes = vec![7; len];
        let value = Prefixed { bytes: &bytes };
        let encoded = wincode::serialize(&value).unwrap();

        let mut expected = u16::try_from(len).unwrap().to_le_bytes().to_vec();
        expected.extend_from_slice(&bytes);
        assert_eq!(encoded, expected);
        assert_eq!(
            wincode::serialized_size(&value).unwrap(),
            u64::try_from(encoded.len()).unwrap()
        );

        let decoded: Prefixed = wincode::deserialize_exact(&encoded).unwrap();
        assert_eq!(decoded, value);
        // Decoding borrows from the input rather than copying
        assert_eq!(decoded.bytes.as_ptr(), encoded[2..].as_ptr());
    }

    #[test]
    fn rejects_oversized_bytes() {
        let bytes = vec![0; u16::MAX as usize + 1];
        let value = Prefixed { bytes: &bytes };
        assert!(wincode::serialized_size(&value).is_err());
        assert!(wincode::serialize(&value).is_err());
        let mut out = Vec::new();
        assert!(wincode::serialize_into(&mut out, &value).is_err());
    }

    #[test_case(&[]; "missing prefix")]
    #[test_case(&[1]; "truncated prefix")]
    #[test_case(&[1, 0]; "missing bytes")]
    #[test_case(&[3, 0, 1, 2]; "truncated bytes")]
    fn rejects_truncated_input(encoded: &[u8]) {
        assert!(wincode::deserialize::<Prefixed>(encoded).is_err());
    }

    #[test]
    fn leaves_trailing_input() {
        let encoded = [1, 0, 9, 8];
        assert_eq!(
            wincode::deserialize::<Prefixed>(&encoded).unwrap(),
            Prefixed { bytes: &[9] }
        );
        assert!(wincode::deserialize_exact::<Prefixed>(&encoded).is_err());
    }
}

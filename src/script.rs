pub(crate) const SCRIPT_SIZE_MAX: usize = 10_000;

pub(crate) const OP_0: u8 = 0x00;

pub(crate) const OP_PUSHDATA1: u8 = 0x4c;

pub(crate) const OP_PUSHDATA2: u8 = 0x4d;

pub(crate) const OP_PUSHDATA4: u8 = 0x4e;

pub(crate) const OP_1_OFFSET: u8 = 0x50;

pub(crate) const OP_1: u8 = 0x51;

pub(crate) const OP_16: u8 = 0x60;

pub(crate) const OP_RETURN: u8 = 0x6a;

pub(crate) const OP_EQUAL: u8 = 0x87;

pub(crate) const OP_HASH160: u8 = 0xa9;

pub(crate) const OP_CHECKSIG: u8 = 0xac;

pub(crate) const OP_CHECKSIGVERIFY: u8 = 0xad;

pub(crate) const OP_CHECKMULTISIG: u8 = 0xae;

pub(crate) const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;

pub(crate) fn next_op<'a>(script: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let length_before = script.len();
    let (&opcode, rest) = script.split_first()?;
    let (data, rest) = match opcode {
        0..OP_PUSHDATA1 => rest.split_at_checked(usize::from(opcode))?,
        OP_PUSHDATA1 => {
            let (&size, rest) = rest.split_first()?;
            rest.split_at_checked(usize::from(size))?
        }
        OP_PUSHDATA2 => {
            let (bytes, rest) = rest.split_first_chunk::<2>()?;
            let size = usize::from(u16::from_le_bytes(*bytes));
            rest.split_at_checked(size)?
        }
        OP_PUSHDATA4 => {
            let (bytes, rest) = rest.split_first_chunk::<4>()?;
            let size = usize::try_from(u32::from_le_bytes(*bytes)).expect("u32 fits in usize");
            rest.split_at_checked(size)?
        }
        _ => (&[][..], rest),
    };
    assert!(rest.len() < length_before);
    assert!(data.len() < length_before);
    *script = rest;
    Some((opcode, data))
}

//! The providers of passkeys that the account page names from the AAGUID of a registration.
//!
//! Each entry is an AAGUID and a name of the community list `passkeydeveloper/passkey-authenticator-aaguids`, at its
//! commit `cbe87dc633b8` of 2026-12-02. Check the table against the list at each release. The application can replace
//! the table ([`RelyingParty::with_providers`](super::RelyingParty::with_providers)).

/// A provider of passkeys: the AAGUID of its authenticator, and its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provider {
    /// The AAGUID of the authenticator of the provider.
    pub aaguid: [u8; 16],
    /// The name that a person knows the provider by.
    pub name: &'static str,
}

/// The common providers of passkeys. A provider can have several AAGUIDs, as Windows Hello has. Each literal keeps the
/// groups of its UUID in the community list, so a reader compares the digits.
pub const PROVIDERS: &[Provider] = &[
    provider(0xbada5566_a7aa_401f_bd96_45619a55120d, "1Password"),
    provider(0xfbfc3007_154e_4ecc_8c0b_6e020557d7bd, "Apple Passwords"),
    provider(0xd548826e_79b4_db40_a3d8_11116f7e8349, "Bitwarden"),
    provider(0xadce0002_35bc_c60a_648b_0b25f1f05503, "Chrome on Mac"),
    provider(0xb5397666_4885_aa6b_cebf_e52262a439a2, "Chromium Browser"),
    provider(0x531126d6_e717_415c_9320_3d9aa6981239, "Dashlane"),
    provider(0x771b48fd_d3d4_4f74_9232_fc157ab0507a, "Edge on Mac"),
    provider(0xf3809540_7f14_49c1_a8b3_8f813b225541, "Enpass"),
    provider(0xea9b8d66_4d01_1d21_3ce4_b6b48cb575d4, "Google Password Manager"),
    provider(0xdd4ec289_e01d_41c9_bb89_70fa845d4bf2, "iCloud Keychain (Managed)"),
    provider(0xa10c6dd9_465e_4226_8198_c7c44b91c555, "Kaspersky Password Manager"),
    provider(0xeaecdef2_1c31_5634_8639_f1cbd9c00a08, "KeePassDX"),
    provider(0xfdb141b2_5d84_443e_8a35_4698c205a502, "KeePassXC"),
    provider(0x0ea242b4_43c4_4a1b_8b17_dd6d0b6baec6, "Keeper"),
    provider(0xb78a0a55_6ef8_d246_a042_ba0f6d55050c, "LastPass"),
    provider(0xd3452668_01fd_4c12_926c_83a4204853aa, "Microsoft Password Manager"),
    provider(0xb84e4048_15dc_4dd0_8640_f4f60813c8af, "NordPass"),
    provider(0xfa37f553_f9b6_4adb_ac53_8bbb57ebdf0d, "Norton Password Manager"),
    provider(0x50726f74_6f6e_5061_7373_50726f746f6e, "Proton Pass"),
    provider(0x53414d53_554e_4700_0000_000000000000, "Samsung Pass"),
    provider(0x08987058_cadc_4b81_b6e1_30de50dcbe96, "Windows Hello"),
    provider(0x9ddd1817_af5a_4672_a2b9_3e3dd95000a9, "Windows Hello"),
    provider(0x6028b017_b1d4_4c02_b4b3_afcdafc96bb2, "Windows Hello"),
    provider(0xb35a26b2_8f6e_4697_ab1d_d44db4da28c6, "Zoho Vault"),
];

/// The provider of the AAGUID `aaguid`, written as one number, and `name`.
const fn provider(aaguid: u128, name: &'static str) -> Provider {
    Provider {
        aaguid: aaguid.to_be_bytes(),
        name,
    }
}

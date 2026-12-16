//! Native Windows WiFi Access Point / BSSID scanner via `WlanApi` (`WlanGetNetworkBssList`).
//! Enriches each BSSID with:
//! - Offline OUI vendor lookup (including virtual multi-SSID MAC masking for Ruijie/UniFi)
//! - Physical AP grouping key (`ap_key`) across 2.4/5/6 GHz radios and multiple SSIDs
//! - Best-effort AP hostname extraction from 802.11 Beacon Information Elements (IE 0x85)

use serde::{Deserialize, Serialize};

use crate::oui::{OuiDatabase, format_mac};
use crate::{CoreError, Result};

/// Single discovered WiFi BSSID (Access Point radio).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub bssid: String,
    pub ap_key: String,
    pub ap_name: Option<String>,
    pub vendor: Option<String>,
    pub rssi_dbm: i32,
    pub link_quality: u32,
    pub frequency_mhz: u32,
    pub channel: u32,
    pub band: String,
    pub phy_type: String,
}

/// Resolves vendor for a WiFi BSSID, falling back to clearing the locally-administered
/// bit (`0x02`) and multi-BSSID nibble bits used by Ruijie/UniFi/enterprise virtual APs.
fn lookup_bssid_vendor(oui: &OuiDatabase, bssid: [u8; 6]) -> Option<String> {
    if let Some(v) = oui.lookup(&format_mac(bssid)).vendor {
        return Some(v);
    }
    // Clear locally-administered bit (e.g. D2:21:F9 -> D0:21:F9, D6:31:27 -> D4:31:27, E2:5D:54 -> E0:5D:54)
    let mut masked = bssid;
    masked[0] &= !0x02;
    if let Some(v) = oui.lookup(&format_mac(masked)).vendor {
        return Some(v);
    }
    // Some Ruijie/Mediatek virtual APs rotate bits 0..3 of byte 0 (e.g. 06/0A/0E:B2:5B -> 00:B2:5B or 04:B2:5B)
    for low in [0x00_u8, 0x04, 0x08, 0x0C] {
        let mut cand = bssid;
        cand[0] = (bssid[0] & 0xF0) | low;
        if let Some(v) = oui.lookup(&format_mac(cand)).vendor {
            return Some(v);
        }
    }
    None
}

/// Computes a physical-AP grouping key that collapses multi-SSID and dual-band BSSIDs
/// belonging to the same hardware AP (matching both UniFi and Ruijie MAC allocation schemes).
#[must_use]
pub fn compute_ap_key(bssid: [u8; 6]) -> String {
    let b0 = bssid[0] & 0xF0;
    let b3_low = bssid[3] & 0x0F;
    // Mask lowest 2 bits of last octet so 2.4G/5G radio pairs (e.g. 9E/9F or B2/B3) group together.
    let b5_base = bssid[5] & 0xFC;
    format!(
        "{:02X}:{:02X}:{:02X}:*{:X}:{:02X}:{:02X}",
        b0, bssid[1], bssid[2], b3_low, bssid[4], b5_base
    )
}

/// Best-effort extraction of AP hostname from 802.11 Beacon Information Elements
/// (supports Cisco/CCX IE 0x85 used by many enterprise APs including Cisco & Ruijie).
fn extract_beacon_ap_name(ies: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let id = ies[i];
        let len = usize::from(ies[i + 1]);
        let start = i + 2;
        let end = start + len;
        if end > ies.len() {
            break;
        }
        // IE 133 (0x85): Cisco CCX1 CKIP + Device Name (device name starts at offset 10, up to 16 bytes)
        if id == 0x85 && len > 10 {
            let name_bytes = &ies[start + 10..end.min(start + 26)];
            let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
            let s = String::from_utf8_lossy(&name_bytes[..nul]).trim().to_owned();
            if s.len() >= 2 && s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                return Some(s);
            }
        }
        i = end;
    }
    None
}

fn freq_to_channel_and_band(freq_khz: u32) -> (u32, u32, &'static str) {
    let mhz = freq_khz / 1000;
    if (2412..=2484).contains(&mhz) {
        let ch = if mhz == 2484 { 14 } else { (mhz - 2407) / 5 };
        (mhz, ch, "2.4 GHz")
    } else if (5170..=5895).contains(&mhz) {
        let ch = (mhz - 5000) / 5;
        (mhz, ch, "5 GHz")
    } else if (5955..=7115).contains(&mhz) {
        let ch = (mhz - 5950) / 5;
        (mhz, ch, "6 GHz")
    } else {
        (mhz, 0, "Other")
    }
}

/// Scans visible WiFi BSSIDs across all local Windows WLAN adapters.
#[cfg(windows)]
pub fn scan_wifi_networks(oui: &OuiDatabase) -> Result<Vec<WifiNetwork>> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WiFi::{
        WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanGetNetworkBssList, WlanOpenHandle, WlanScan,
        dot11_BSS_type_any, dot11_phy_type_eht, dot11_phy_type_erp, dot11_phy_type_he,
        dot11_phy_type_ht, dot11_phy_type_ofdm, dot11_phy_type_vht,
    };

    let mut negotiated_version = 0_u32;
    let mut handle = HANDLE::default();

    // SAFETY: `WlanOpenHandle` initializes `handle`, closed before returning.
    // All WLAN API memory returned by `WlanEnumInterfaces` and `WlanGetNetworkBssList`
    // is freed with `WlanFreeMemory`.
    unsafe {
        let rc = WlanOpenHandle(2, None, &mut negotiated_version, &mut handle);
        if rc != 0 {
            return Err(CoreError::Network(format!(
                "WlanOpenHandle failed (code {rc} — is Wi-Fi adapter enabled?)"
            )));
        }

        let mut iface_list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let rc = WlanEnumInterfaces(handle, None, &mut iface_list_ptr);
        if rc != 0 || iface_list_ptr.is_null() {
            let _ = WlanCloseHandle(handle, None);
            return Err(CoreError::Network(format!(
                "WlanEnumInterfaces failed (code {rc})"
            )));
        }

        let mut networks = Vec::new();
        let iface_count = (*iface_list_ptr).dwNumberOfItems as usize;
        let ifaces = std::slice::from_raw_parts(
            (*iface_list_ptr).InterfaceInfo.as_ptr(),
            iface_count,
        );

        for iface in ifaces {
            let _ = WlanScan(handle, &iface.InterfaceGuid, None, None, None);

            let mut bss_list_ptr: *mut WLAN_BSS_LIST = std::ptr::null_mut();
            let bss_rc = WlanGetNetworkBssList(
                handle,
                &iface.InterfaceGuid,
                None,
                dot11_BSS_type_any,
                false,
                None,
                &mut bss_list_ptr,
            );

            if bss_rc == 0 && !bss_list_ptr.is_null() {
                let count = (*bss_list_ptr).dwNumberOfItems as usize;
                let entries_ptr = (*bss_list_ptr).wlanBssEntries.as_ptr();
                let entries = std::slice::from_raw_parts(entries_ptr, count);

                for (idx, entry) in entries.iter().enumerate() {
                    let ssid_len = (entry.dot11Ssid.uSSIDLength as usize).min(32);
                    let raw_ssid = String::from_utf8_lossy(&entry.dot11Ssid.ucSSID[..ssid_len])
                        .trim_matches('\0')
                        .to_owned();
                    let ssid = if raw_ssid.is_empty() {
                        "<Hidden SSID>".to_owned()
                    } else {
                        raw_ssid
                    };

                    let bssid_bytes = entry.dot11Bssid;
                    let bssid = format_mac(bssid_bytes);
                    let ap_key = compute_ap_key(bssid_bytes);
                    let vendor = lookup_bssid_vendor(oui, bssid_bytes);

                    // Parse raw Beacon Information Elements if present.
                    let ap_name = if entry.ulIeSize > 0 {
                        let entry_base = entries_ptr.add(idx).cast::<u8>();
                        let ie_ptr = entry_base.add(entry.ulIeOffset as usize);
                        let ie_slice =
                            std::slice::from_raw_parts(ie_ptr, entry.ulIeSize as usize);
                        let _ = std::mem::size_of::<WLAN_BSS_ENTRY>();
                        extract_beacon_ap_name(ie_slice)
                    } else {
                        None
                    };

                    let (frequency_mhz, channel, band) =
                        freq_to_channel_and_band(entry.ulChCenterFrequency);

                    let phy_type = if entry.dot11BssPhyType == dot11_phy_type_eht {
                        "Wi-Fi 7 (802.11be)"
                    } else if entry.dot11BssPhyType == dot11_phy_type_he {
                        "Wi-Fi 6 (802.11ax)"
                    } else if entry.dot11BssPhyType == dot11_phy_type_vht {
                        "Wi-Fi 5 (802.11ac)"
                    } else if entry.dot11BssPhyType == dot11_phy_type_ht {
                        "Wi-Fi 4 (802.11n)"
                    } else if entry.dot11BssPhyType == dot11_phy_type_ofdm {
                        "802.11a"
                    } else if entry.dot11BssPhyType == dot11_phy_type_erp {
                        "802.11g"
                    } else {
                        "802.11"
                    };

                    networks.push(WifiNetwork {
                        ssid,
                        bssid,
                        ap_key,
                        ap_name,
                        vendor,
                        rssi_dbm: entry.lRssi,
                        link_quality: entry.uLinkQuality,
                        frequency_mhz,
                        channel,
                        band: band.to_owned(),
                        phy_type: phy_type.to_owned(),
                    });
                }

                WlanFreeMemory(bss_list_ptr.cast());
            }
        }

        WlanFreeMemory(iface_list_ptr.cast());
        let _ = WlanCloseHandle(handle, None);

        networks.sort_by(|a, b| b.rssi_dbm.cmp(&a.rssi_dbm));
        Ok(networks)
    }
}

#[cfg(not(windows))]
pub fn scan_wifi_networks(_oui: &OuiDatabase) -> Result<Vec<WifiNetwork>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_unifi_and_ruijie_virtual_bssids_per_ap() {
        // UniFi AP-CNIWIKA07: 2.4G + 5G multi-SSID
        let a = compute_ap_key([0xD0, 0x21, 0xF9, 0x88, 0x18, 0x9E]);
        let b = compute_ap_key([0xD2, 0x21, 0xF9, 0x98, 0x18, 0x9F]);
        let c = compute_ap_key([0xD2, 0x21, 0xF9, 0xC8, 0x18, 0x9E]);
        assert_eq!(a, b);
        assert_eq!(b, c);

        // Ruijie multi-SSID
        let r1 = compute_ap_key([0xD6, 0x31, 0x27, 0x4C, 0x83, 0x66]);
        let r2 = compute_ap_key([0xD6, 0x31, 0x27, 0xCC, 0x83, 0x66]);
        assert_eq!(r1, r2);
    }
}

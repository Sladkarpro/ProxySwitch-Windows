use crate::Millis;
use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows::Win32::System::Time::{
    FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx,
};

const EPOCH_GAP_MS: u64 = 11_644_473_600_000;

pub fn local_offset_minutes(utc_ms: Millis) -> i32 {
    let Some(utc) = to_system_time(utc_ms) else {
        return 0;
    };
    let mut local = SYSTEMTIME::default();
    if unsafe { SystemTimeToTzSpecificLocalTimeEx(None, &utc, &mut local) }.is_err() {
        return 0;
    }
    let Some(local_ms) = to_millis(&local) else {
        return 0;
    };
    i32::try_from((local_ms as i64 - utc_ms as i64) / 60_000).unwrap_or(0)
}

fn to_system_time(ms: Millis) -> Option<SYSTEMTIME> {
    let ticks = ms.checked_add(EPOCH_GAP_MS)?.checked_mul(10_000)?;
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut system = SYSTEMTIME::default();
    unsafe { FileTimeToSystemTime(&file, &mut system) }.ok()?;
    Some(system)
}

fn to_millis(system: &SYSTEMTIME) -> Option<Millis> {
    let mut file = FILETIME::default();
    unsafe { SystemTimeToFileTime(system, &mut file) }.ok()?;
    let ticks = (u64::from(file.dwHighDateTime) << 32) | u64::from(file.dwLowDateTime);
    (ticks / 10_000).checked_sub(EPOCH_GAP_MS)
}

#[cfg(test)]
mod tests {
    use super::local_offset_minutes;

    const JANUARY_15: u64 = 1_768_489_200_000;
    const JULY_15: u64 = 1_784_127_600_000;

    #[test]
    fn local_offset_is_within_valid_timezone_range() {
        assert!((-720..=840).contains(&local_offset_minutes(JANUARY_15)));
        assert!((-720..=840).contains(&local_offset_minutes(JULY_15)));
    }
}

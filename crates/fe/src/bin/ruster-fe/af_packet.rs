//! The AF_PACKET backend: copies of the frames the kernel receives.

use std::thread;

use ruster_core::{IfId, MonotonicMillis};
use ruster_io_afpacket::{
    AfPacketIo, AfPacketPlatform, PortConfig, RingGeometry, RxWait, ValidatedConfig,
    DEFAULT_MAX_FRAME_LEN, TPACKET_V3_ETHERNET_MAC_OFFSET,
};
use ruster_proto::daemon;

use crate::{if_index, Backend};

/// The ring's frame for frames of up to [`DEFAULT_MAX_FRAME_LEN`]: room for the
/// kernel's per-frame header and the frame.
const FRAME_SIZE: u32 = 2_048;
const BLOCK_SIZE: u32 = 65_536;
/// The blocks of the receive and of the transmit ring with [`FRAME_SIZE`].
const RX_BLOCKS: u32 = 8;
const TX_BLOCKS: u32 = 4;
/// The most blocks of the receive ring (its frames are packed by their length, so
/// it need not grow as the transmit ring does).
const RX_BLOCKS_MOST: u32 = 32;
/// The longest frame the rings are made for: an MTU of 9216.
const MAX_FRAME_MOST: usize = 9_216 + 14;
/// Kick-and-reap rounds per drain call.
const DRAIN_ROUNDS: u32 = 8;

/// The ring's frame size for frames of up to `max_frame` bytes: the smallest
/// that holds the kernel's header and the frame, and tiles the block.
fn frame_size(max_frame: usize) -> u32 {
    let needs = TPACKET_V3_ETHERNET_MAC_OFFSET + max_frame;
    let mut size = FRAME_SIZE;
    while (size as usize) < needs && size < BLOCK_SIZE {
        size *= 2;
    }
    size
}

/// The receive and the transmit ring for frames of up to `max_frame` bytes. The
/// transmit ring keeps its number of frames whatever their size.
fn rings(max_frame: usize) -> (RingGeometry, RingGeometry) {
    let frame_size = frame_size(max_frame);
    let times = frame_size / FRAME_SIZE;
    let ring = |block_count: u32, retire_timeout_ms: u32| RingGeometry {
        block_size: BLOCK_SIZE,
        block_count,
        frame_size,
        frame_count: BLOCK_SIZE / frame_size * block_count,
        retire_timeout_ms,
        private_size: 0,
        feature_flags: 0,
    };
    (
        ring((RX_BLOCKS * times).min(RX_BLOCKS_MOST), 4),
        ring(TX_BLOCKS * times, 0),
    )
}

/// The MTU of `device` in this network namespace.
fn device_mtu(device: &str) -> Result<usize, String> {
    let path = format!("/sys/class/net/{device}/mtu");
    let text = std::fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))?;
    text.trim()
        .parse()
        .map_err(|_| format!("{path}: not a number"))
}

/// Opens `devices`, with rings for the longest frame any of them carries (its MTU
/// when this starts, and the Ethernet header). Also returns the longest frame
/// each carries.
pub fn open(devices: &[String]) -> Result<(AfPacketIo, Vec<u32>), String> {
    let mut frames = Vec::with_capacity(devices.len());
    for device in devices {
        let frame = (device_mtu(device)? + 14).min(MAX_FRAME_MOST);
        frames.push(u32::try_from(frame).unwrap_or(u32::MAX));
    }
    let max_frame = frames
        .iter()
        .map(|&frame| frame as usize)
        .max()
        .unwrap_or(DEFAULT_MAX_FRAME_LEN);
    let (rx, tx) = rings(max_frame);
    let mut ports = Vec::with_capacity(devices.len());
    for (index, device) in devices.iter().enumerate() {
        let interface = u16::try_from(index)
            .map(IfId)
            .map_err(|_| "too many devices".to_owned())?;
        ports.push(PortConfig {
            interface,
            if_index: if_index(device)?,
            rx,
            tx,
        });
    }
    let page = AfPacketPlatform::page_size().map_err(|error| format!("{error:?}"))?;
    let config =
        ValidatedConfig::new(&ports, page, max_frame).map_err(|error| format!("{error:?}"))?;
    let io = AfPacketIo::open(config).map_err(|error| format!("opening the devices: {error:?}"))?;
    Ok((io, frames))
}

/// Waiting for AF_PACKET input between steps.
pub struct Waiter {
    /// How long to wait for input while idle, up to [`crate::IDLE_LONGEST_MS`].
    idle: daemon::Idle,
    /// The last wait said ready, and the step after it found nothing.
    ready_unused: bool,
}

impl Default for Waiter {
    fn default() -> Self {
        Self {
            idle: daemon::Idle::up_to(crate::IDLE_LONGEST_MS),
            ready_unused: false,
        }
    }
}

impl Backend<AfPacketIo> for Waiter {
    fn set_clock(&mut self, io: &mut AfPacketIo, now: MonotonicMillis) {
        io.set_clock(now);
    }

    fn after_step(&mut self, io: &mut AfPacketIo, busy: bool) -> Result<(), String> {
        if io.is_stopped() {
            return Err("the packet backend stopped".into());
        }
        if busy {
            self.ready_unused = false;
            self.idle.after(true);
        } else if self.ready_unused {
            // A readiness RX cannot consume (a socket condition): sleep, do not spin.
            self.ready_unused = false;
            thread::sleep(daemon::IDLE_MAX);
        } else {
            let woke = io
                .wait_rx(self.idle.after(false).unwrap_or(1))
                .map_err(|error| format!("waiting for packets: {error:?}"))?;
            self.ready_unused = woke == RxWait::Ready;
        }
        Ok(())
    }

    fn drain(&mut self, io: &mut AfPacketIo) -> bool {
        io.drain(DRAIN_ROUNDS).is_drained()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With devices of MTU 1500 the rings are what they always were.
    #[test]
    fn the_rings_for_1514_byte_frames_are_two_kilobyte_frames() {
        let (rx, tx) = rings(DEFAULT_MAX_FRAME_LEN);
        assert_eq!(
            (rx.frame_size, rx.block_count, rx.frame_count),
            (2_048, 8, 256)
        );
        assert_eq!(
            (tx.frame_size, tx.block_count, tx.frame_count),
            (2_048, 4, 128)
        );
    }

    /// Every size up to the longest: both rings are ones the backend takes, the
    /// frame holds the kernel's header and the longest frame, and the transmit
    /// ring keeps its 128 frames.
    #[test]
    fn the_rings_for_longer_frames_hold_them_and_are_valid() {
        for max_frame in [
            60,
            1_414,
            1_514,
            1_774,
            1_775,
            3_822,
            3_823,
            7_918,
            7_919,
            9_014,
            MAX_FRAME_MOST,
        ] {
            let (rx, tx) = rings(max_frame);
            rx.validate_rx(4_096, max_frame).expect("receive ring");
            tx.validate_tx(4_096, max_frame).expect("transmit ring");
            assert!(rx.frame_size as usize >= TPACKET_V3_ETHERNET_MAC_OFFSET + max_frame);
            assert_eq!(tx.frame_count, 128, "{max_frame}");
            assert!(rx.block_count <= RX_BLOCKS_MOST);
        }
        assert_eq!(frame_size(1_774), 2_048);
        assert_eq!(frame_size(1_775), 4_096);
        assert_eq!(frame_size(9_014), 16_384);
        assert_eq!(frame_size(MAX_FRAME_MOST), 16_384);
    }
}

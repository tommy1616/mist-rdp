#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ViewportPoint {
    pub(crate) pixel: (i32, i32),
    pub(crate) inside: bool,
}

impl ViewportPoint {
    pub(crate) fn normalized(self, frame: (usize, usize)) -> (i32, i32) {
        let axis = |pixel, size: usize| {
            (f64::from(pixel) * 65535.0 / size.saturating_sub(1).max(1) as f64).round() as i32
        };
        (axis(self.pixel.0, frame.0), axis(self.pixel.1, frame.1))
    }
}

/// Invert minifb 0.28's macOS AspectRatioStretch quad (OSXWindowFrameView.m).
/// The view and pointer use Cocoa points. Metal scales the whole quad to the drawable.
pub(crate) fn map_point(
    view: (f32, f32),
    frame: (usize, usize),
    point: (f32, f32),
) -> Option<ViewportPoint> {
    let (w, h) = view;
    let (fw, fh) = frame;
    if w < 1.0 || h < 1.0 || fw == 0 || fh == 0 || !point.0.is_finite() || !point.1.is_finite() {
        return None;
    }

    let aspect = fw as f32 / fh as f32;
    // minifb truncates the extent and centers from the bottom-left in Metal clip space.
    let (left, bottom, width, height) = if aspect > w / h {
        let height = (w / aspect).trunc();
        (0.0, ((h - height) / 2.0).trunc(), w.trunc(), height)
    } else {
        let width = (h * aspect).trunc();
        (((w - width) / 2.0).trunc(), 0.0, width, h.trunc())
    };
    if width == 0.0 || height == 0.0 {
        return None;
    }
    let u = (point.0 - left) / width;
    let v = (point.1 - (h - (bottom + height))) / height;
    let pixel = |fraction: f32, size: usize| {
        ((fraction * size as f32).floor() as i32).clamp(0, size as i32 - 1)
    };
    Some(ViewportPoint {
        pixel: (pixel(u, fw), pixel(v, fh)),
        inside: (0.0..1.0).contains(&u) && (0.0..1.0).contains(&v),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_each_corner_and_center_on_retina() {
        let view = (960.0, 540.0);
        let frame = (1920, 1080);
        for (point, pixel, norm) in [
            ((0.25, 0.25), (0, 0), (0, 0)),
            ((959.75, 0.25), (1919, 0), (65535, 0)),
            ((0.25, 539.75), (0, 1079), (0, 65535)),
            ((959.75, 539.75), (1919, 1079), (65535, 65535)),
            ((480.0, 270.0), (960, 540), (32785, 32798)),
        ] {
            let mapped = map_point(view, frame, point).unwrap();
            assert!(mapped.inside);
            assert_eq!(mapped.pixel, pixel);
            assert_eq!(mapped.normalized(frame), norm);
        }
    }

    #[test]
    fn handles_odd_letterbox_offsets_and_clamps_outside_drag() {
        let view = (1000.0, 701.0);
        let frame = (2000, 1000);
        let above = map_point(view, frame, (500.0, 100.5)).unwrap();
        assert!(!above.inside);
        assert_eq!(above.pixel, (1000, 0));
        let top = map_point(view, frame, (500.0, 101.0)).unwrap();
        assert!(top.inside);
        assert_eq!(top.pixel, (1000, 0));
        let below = map_point(view, frame, (500.0, 601.0)).unwrap();
        assert!(!below.inside);
        assert_eq!(below.pixel, (1000, 999));
    }

    #[test]
    fn follows_window_and_frame_changes_with_pillarboxing() {
        let point = (1000.0, 300.0);
        assert_eq!(
            map_point((1200.0, 600.0), (2400, 1200), point)
                .unwrap()
                .pixel,
            (2000, 600)
        );
        let narrow = map_point((1200.0, 600.0), (800, 800), point).unwrap();
        assert!(!narrow.inside);
        assert_eq!(narrow.pixel, (799, 400));
        let wider = map_point((1600.0, 600.0), (800, 800), point).unwrap();
        assert!(wider.inside);
        assert_eq!(wider.pixel, (666, 400));
    }

    #[test]
    fn handles_empty_drawables_and_single_pixel_frames() {
        assert!(map_point((0.0, 4.0), (8, 8), (0.0, 0.0)).is_none());
        assert!(map_point((4.0, 4.0), (8, 0), (0.0, 0.0)).is_none());
        assert!(map_point((4.0, 4.0), (1, 100), (0.0, 0.0)).is_none());
        let single = map_point((4.0, 4.0), (1, 1), (2.0, 2.0)).unwrap();
        assert_eq!(single.normalized((1, 1)), (0, 0));
    }
}

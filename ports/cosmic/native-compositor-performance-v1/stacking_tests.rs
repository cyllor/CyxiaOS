// SPDX-License-Identifier: MIT
use smithay::{
    backend::renderer::{
        damage::OutputDamageTracker,
        element::{Id, Kind, solid::SolidColorRenderElement},
        utils::CommitCounter,
    },
    utils::{Physical, Rectangle, Transform},
};

fn layer(geometry: Rectangle<i32, Physical>, alpha: f32) -> SolidColorRenderElement {
    SolidColorRenderElement::new(
        Id::new(),
        geometry,
        CommitCounter::default(),
        [0.0, 0.0, 0.0, alpha],
        Kind::Unspecified,
    )
}

fn damage(
    tracker: &mut OutputDamageTracker,
    layers: &[SolidColorRenderElement],
) -> Vec<Rectangle<i32, Physical>> {
    tracker
        .damage_output(1, layers)
        .unwrap()
        .0
        .cloned()
        .unwrap_or_default()
}

fn main() {
    let output = Rectangle::from_size((1024, 768).into());
    let popup_rect = Rectangle::new((512, 32).into(), (1, 1).into());
    let wallpaper = layer(output, 1.0);
    let popup = layer(popup_rect, 0.5);
    let mut tracker = OutputDamageTracker::new(output.size, 1.0, Transform::Normal);
    assert_eq!(
        damage(&mut tracker, std::slice::from_ref(&wallpaper)),
        [output]
    );
    assert_eq!(
        damage(&mut tracker, &[popup.clone(), wallpaper.clone()]),
        [popup_rect],
        "inserting a popup"
    );
    assert!(damage(&mut tracker, &[popup.clone(), wallpaper.clone()]).is_empty());
    assert_eq!(
        damage(&mut tracker, std::slice::from_ref(&wallpaper)),
        [popup_rect],
        "closing a popup"
    );

    let overlay = layer(Rectangle::new((510, 30).into(), (8, 8).into()), 0.5);
    let mut tracker = OutputDamageTracker::new(output.size, 1.0, Transform::Normal);
    damage(
        &mut tracker,
        &[overlay.clone(), popup.clone(), wallpaper.clone()],
    );
    let reordered = damage(
        &mut tracker,
        &[popup.clone(), overlay.clone(), wallpaper.clone()],
    );
    assert!(
        reordered.iter().any(|rect| rect.contains(popup_rect.loc)),
        "overlapping layers changed order"
    );

    let mut tracker = OutputDamageTracker::new(output.size, 1.0, Transform::Normal);
    damage(
        &mut tracker,
        &[
            popup.clone(),
            overlay.clone(),
            popup.clone(),
            wallpaper.clone(),
        ],
    );
    let repeated = damage(&mut tracker, &[popup.clone(), popup, overlay, wallpaper]);
    assert!(
        repeated.iter().any(|rect| rect.contains(popup_rect.loc)),
        "reordered instances with a shared ID"
    );

    println!("COSMIC_DAMAGE_STACKING_PASS");
}

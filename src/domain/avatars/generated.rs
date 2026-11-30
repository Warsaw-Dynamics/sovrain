//! The SVG avatar of a user without a photo (Java org/avatars/GeneratedAvatar): byte-equal to Java's for one
//! seed and style, so a cached `/avatars/<sub>-<style>.svg` stays the same picture whichever server drew it.

use std::f64::consts::PI;

use super::AvatarStyle;

const PALETTE: [&str; 8] = ["#059669", "#0d9488", "#3ecf8e", "#1d4ed8", "#4f46e5", "#7c3aed", "#b45309", "#be123c"];
const DEEP: [&str; 4] = ["#0b1f19", "#0f172a", "#160f2b", "#1c1410"];

pub fn svg(seed: &str, style: AvatarStyle) -> String {
    let key = format!("{}|{seed}", style.slug());
    let id = format!("av{}", base36(hash(&format!("{key}|"))));
    let mut t = Rng(hash(&key));
    let body = match style {
        AvatarStyle::Mix => mix(&mut t, &id),
        AvatarStyle::Topography => topography(&mut t, &id),
        AvatarStyle::Fingerprint => fingerprint(&mut t, &id),
        AvatarStyle::Pixels => pixels(&mut t, &id),
        AvatarStyle::Kaleidoscope => kaleidoscope(&mut t, &id),
        AvatarStyle::Paper => paper(&mut t, &id),
    };
    format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" class="{id}">{body}</svg>"#)
}

fn mix(t: &mut Rng, id: &str) -> String {
    let cs = t.pick_n(&PALETTE, 3);
    let gap = t.pick(&[6, 7, 8]);
    let (mut rules, mut blobs) = (String::new(), String::new());
    for (i, colour) in cs.iter().enumerate() {
        let d = t.integer(14, 24);
        let delay = -t.integer(0, 10);
        let (x, y) = (t.integer(-10, 10), t.integer(-10, 10));
        rules += &format!(
            ".$ .b{i}{{animation:$-d{i} {d}s ease-in-out {delay}s infinite alternate}}@keyframes $-d{i}{{to{{transform:translate({x}px,{y}px)}}}}"
        );
        let (cx, cy, r) = (t.integer(10, 54), t.integer(10, 54), t.integer(16, 22));
        blobs += &format!(r#"<circle class="b{i}" cx="{cx}" cy="{cy}" r="{r}" fill="{colour}" fill-opacity=".55"/>"#);
    }
    let dx = t.pick(&[-1, 1]) * gap;
    let dy = t.pick(&[-1, 0, 1]) * gap;
    let pan = t.integer(6, 10);
    rules += &format!(".$ .lat{{animation:$-pan {pan}s linear infinite}}@keyframes $-pan{{to{{transform:translate({dx}px,{dy}px)}}}}");
    let half = num(f64::from(gap) / 2.0);
    let (offset, side) = (2 * gap, 64 + 4 * gap);
    css(id, &rules)
        + &format!(
            r##"<defs><filter id="{id}f" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="7"/></filter><pattern id="{id}p" width="{gap}" height="{gap}" patternUnits="userSpaceOnUse"><circle cx="{half}" cy="{half}" r=".7" fill="#171717" fill-opacity=".4"/></pattern></defs><rect width="64" height="64" fill="#f5f6f5"/><g filter="url(#{id}f)">{blobs}</g><rect class="lat" x="-{offset}" y="-{offset}" width="{side}" height="{side}" fill="url(#{id}p)"/>"##
        )
}

fn topography(t: &mut Rng, id: &str) -> String {
    let base = t.pick(&DEEP);
    let c = t.pick(&PALETTE);
    let mut hills = vec![(t.integer(22, 42), t.integer(22, 42), 7)];
    if t.next() < 0.6 {
        hills.push((t.pick(&[10, 54]), t.pick(&[10, 54]), 4));
    }
    let mut out = String::new();
    for (x, y, rings) in hills {
        let radius = if rings == 7 { 4.6 } else { 4.0 };
        let shape = Blob::new(t, f64::from(x), f64::from(y), radius, 0.14);
        for k in 1..=rings {
            out += &format!(
                r#"<path class="k" style="transform-origin:{x}px {y}px;animation-delay:-{}s" d="{}" fill="none" stroke="{c}" stroke-width=".8" stroke-opacity="{}"/>"#,
                num(f64::from(k) * 0.6),
                shape.ring(f64::from(k)),
                num(1.0 - f64::from(k) / (f64::from(rings) + 2.0))
            );
        }
    }
    css(id, ".$ .k{animation:$-br 5s ease-in-out infinite alternate}@keyframes $-br{to{transform:scale(1.07)}}")
        + &format!(r#"<rect width="64" height="64" fill="{base}"/>{out}"#)
}

fn fingerprint(t: &mut Rng, id: &str) -> String {
    let base = t.pick(&DEEP);
    let c = t.pick(&PALETTE);
    let cy = t.integer(34, 38);
    let shape = Blob::new(t, 32.0, f64::from(cy), 3.0, 0.1);
    let mut ridges = String::new();
    for k in 1..=11 {
        let dash = t.integer(70, 94);
        let offset = t.integer(0, 100);
        ridges += &format!(
            r#"<path pathLength="100" stroke-dasharray="{dash} {}" stroke-dashoffset="{offset}" d="{}"/>"#,
            100 - dash,
            shape.ring(f64::from(k))
        );
    }
    let (w, y) = (0.6_f64, f64::from(cy));
    let beam = format!(
        "M32 {cy} L{} L{}Z",
        pt(32.0 + 70.0 * (-w).cos(), y + 70.0 * (-w).sin()),
        pt(32.0 + 70.0 * w.cos(), y + 70.0 * w.sin())
    );
    let rules = format!(
        ".$ .beam{{transform-origin:32px {cy}px;animation:$-sw {}s linear infinite}}@keyframes $-sw{{to{{transform:rotate(360deg)}}}}",
        t.integer(6, 9)
    );
    css(id, &rules)
        + &format!(
            r##"<defs><mask id="{id}m"><path class="beam" d="{beam}" fill="#fff"/></mask><g id="{id}r" fill="none" stroke-width="1.1" stroke-linecap="round">{ridges}</g></defs><rect width="64" height="64" fill="{base}"/><use href="#{id}r" stroke="{c}" stroke-opacity=".55"/><use href="#{id}r" stroke="#e8fff6" mask="url(#{id}m)"/>"##
        )
}

fn pixels(t: &mut Rng, id: &str) -> String {
    let base = t.pick(&DEEP);
    let cs = t.pick_n(&PALETTE, 2);
    let mut cells = String::new();
    let mut on = 0;
    for y in 0..5 {
        for x in 0..3 {
            if t.next() < 0.48 && on < 11 {
                continue;
            }
            on += 1;
            let fill = if t.next() < 0.2 { cs[1] } else { cs[0] };
            cells += &pixel(x, y, fill);
            if x != 2 {
                cells += &pixel(4 - x, y, fill);
            }
        }
    }
    css(id, ".$ .px{animation:$-px 3s ease-in-out infinite alternate}@keyframes $-px{to{opacity:.35}}")
        + &format!(r#"<rect width="64" height="64" fill="{base}"/>{cells}"#)
}

fn pixel(cx: i32, y: i32, fill: &str) -> String {
    format!(
        r#"<rect class="px" style="animation-delay:-{}s" x="{}" y="{}" width="8.4" height="8.4" rx="2" fill="{fill}"/>"#,
        num(f64::from(cx + y) * 0.35),
        num(8.0 + f64::from(cx) * 9.6 + 0.6),
        num(8.0 + f64::from(y) * 9.6 + 0.6)
    )
}

fn kaleidoscope(t: &mut Rng, id: &str) -> String {
    let base = t.pick(&DEEP);
    let cs = t.pick_n(&PALETTE, 3);
    let n = t.pick(&[6, 8]);
    let a = PI * 2.0 / f64::from(n);
    let mut shapes = String::new();
    for _ in 0..5 {
        let r = t.range(6.0, 32.0);
        let th = t.range(0.0, a);
        let (px, py) = (32.0 + r * th.cos(), 32.0 + r * th.sin());
        let s = t.range(2.5, 6.0);
        let col = t.pick(&cs);
        shapes += &if t.next() < 0.5 {
            format!(r#"<circle cx="{}" cy="{}" r="{}" fill="{col}"/>"#, num(px), num(py), num(s))
        } else {
            format!(
                r#"<path d="M{} L{} L{}Z" fill="{col}"/>"#,
                pt(px, py - s),
                pt(px + s, py + s),
                pt(px - s, py + s)
            )
        };
    }
    let rules = format!(
        ".$ .kal{{transform-origin:32px 32px;animation:$-k {}s linear infinite}}@keyframes $-k{{to{{transform:rotate(360deg)}}}}",
        t.integer(40, 70)
    );
    let wedge = format!("M32 32 L72 32 A40 40 0 0 1 {}Z", pt(32.0 + 40.0 * a.cos(), 32.0 + 40.0 * a.sin()));
    css(id, &rules)
        + &format!(
            r##"<defs><clipPath id="{id}w"><path d="{wedge}"/></clipPath><g id="{id}s" clip-path="url(#{id}w)">{shapes}</g></defs><rect width="64" height="64" fill="{base}"/><g class="kal">{}</g>"##,
            mirrored(id, n)
        )
}

fn mirrored(id: &str, n: i32) -> String {
    let deg = 360.0 / f64::from(n);
    (0..n)
        .map(|k| {
            let transform = if k % 2 == 1 {
                format!("rotate({} 32 32) translate(0 64) scale(1 -1)", num(f64::from(k + 1) * deg))
            } else {
                format!("rotate({} 32 32)", num(f64::from(k) * deg))
            };
            format!(r##"<use href="#{id}s" transform="{transform}"/>"##)
        })
        .collect()
}

fn paper(t: &mut Rng, id: &str) -> String {
    let c = t.pick(&PALETTE);
    let mut g = [[(0.0, 0.0); 4]; 4];
    for (y, row) in g.iter_mut().enumerate() {
        for (x, point) in row.iter_mut().enumerate() {
            let edge = x == 0 || y == 0 || x == 3 || y == 3;
            let mut jitter = || if edge { 0.0 } else { t.range(-5.0, 5.0) };
            let px = (x * 64) as f64 / 3.0 + jitter();
            let py = (y * 64) as f64 / 3.0 + jitter();
            *point = (px, py);
        }
    }
    let mut tris = String::new();
    for y in 0..3 {
        for x in 0..3 {
            let (p, q, r, s) = (g[y][x], g[y][x + 1], g[y + 1][x], g[y + 1][x + 1]);
            if t.next() < 0.5 {
                tris += &fold(t, p, q, s);
                tris += &fold(t, p, s, r);
            } else {
                tris += &fold(t, p, q, r);
                tris += &fold(t, q, s, r);
            }
        }
    }
    css(id, ".$ .sh{opacity:0;animation:$-sh 6s ease-in-out infinite}@keyframes $-sh{50%{opacity:.28}}")
        + &format!(
            r##"<rect width="64" height="64" fill="{c}"/><g stroke="#fff" stroke-opacity=".08" stroke-width=".4">{tris}</g>"##
        )
}

fn fold(t: &mut Rng, a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> String {
    let d = format!("M{} L{} L{}Z", pt(a.0, a.1), pt(b.0, b.1), pt(c.0, c.1));
    let shade = t.range(-0.32, 0.22);
    let cx = (a.0 + b.0 + c.0) / 3.0;
    format!(
        r##"<path d="{d}" fill="{}" fill-opacity="{}"/><path class="sh" style="animation-delay:{}s" d="{d}" fill="#fff"/>"##,
        if shade < 0.0 { "#000" } else { "#fff" },
        num(shade.abs()),
        num(cx / 64.0 * 1.6)
    )
}

/// A closed wobbly ring round (cx, cy); `ring(k)` scales it, so nested rings share one outline.
struct Blob {
    cx: f64,
    cy: f64,
    r: f64,
    harmonics: [(f64, f64); 3],
}

impl Blob {
    fn new(t: &mut Rng, cx: f64, cy: f64, r: f64, wob: f64) -> Blob {
        let mut harmonic = |amplitude: f64| (t.range(-amplitude, amplitude), t.range(0.0, 6.3));
        let harmonics = [harmonic(wob), harmonic(wob), harmonic(wob / 2.0)];
        Blob { cx, cy, r, harmonics }
    }

    fn ring(&self, k: f64) -> String {
        let points: Vec<(f64, f64)> = (0..14)
            .map(|i| {
                let a = f64::from(i) / 14.0 * PI * 2.0;
                let mut m = 1.0;
                for (j, (amplitude, phase)) in self.harmonics.iter().enumerate() {
                    m += amplitude * ((j as f64 + 2.0) * a + phase).sin();
                }
                (self.cx + a.cos() * self.r * k * m, self.cy + a.sin() * self.r * k * m)
            })
            .collect();
        smooth(&points)
    }
}

/// Closed Catmull-Rom curve through the points, as cubic Béziers.
fn smooth(pts: &[(f64, f64)]) -> String {
    let n = pts.len();
    let mut d = format!("M{}", pt(pts[0].0, pts[0].1));
    for i in 0..n {
        let (p0, p1, p2, p3) = (pts[(i + n - 1) % n], pts[i], pts[(i + 1) % n], pts[(i + 2) % n]);
        d += &format!(
            " C{} {} {}",
            pt(p1.0 + (p2.0 - p0.0) / 6.0, p1.1 + (p2.1 - p0.1) / 6.0),
            pt(p2.0 - (p3.0 - p1.0) / 6.0, p2.1 - (p3.1 - p1.1) / 6.0),
            pt(p2.0, p2.1)
        );
    }
    d + "Z"
}

fn css(id: &str, rules: &str) -> String {
    format!(
        "<style>{}@media (prefers-reduced-motion: reduce){{.{id} *{{animation:none!important}}}}</style>",
        rules.replace('$', id)
    )
}

fn pt(x: f64, y: f64) -> String {
    format!("{} {}", round(x, 1), round(y, 1))
}

fn num(n: f64) -> String {
    round(n, 2)
}

/// Java's `BigDecimal.valueOf(n).setScale(places, HALF_UP).stripTrailingZeros().toPlainString()`: half-up
/// rounding of the shortest decimal that reads back as `n` (Rust's `Display`, Java's `Double.toString`).
fn round(n: f64, places: usize) -> String {
    let text = format!("{}", n.abs());
    let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
    let mut digits: Vec<u8> = whole.bytes().chain(fraction.bytes().chain(std::iter::repeat(b'0')).take(places)).collect();
    if fraction.as_bytes().get(places).is_some_and(|&digit| digit >= b'5') {
        carry(&mut digits);
    }
    let point = digits.len() - places;
    let (whole, fraction) = digits.split_at(point);
    let whole = std::str::from_utf8(whole).unwrap_or("0");
    let fraction = std::str::from_utf8(fraction).unwrap_or("").trim_end_matches('0');
    let magnitude = if fraction.is_empty() { whole.to_string() } else { format!("{whole}.{fraction}") };
    let zero = magnitude.bytes().all(|b| b == b'0' || b == b'.');
    match n.is_sign_negative() && !zero {
        true => format!("-{magnitude}"),
        false => magnitude,
    }
}

fn carry(digits: &mut Vec<u8>) {
    for digit in digits.iter_mut().rev() {
        if *digit == b'9' {
            *digit = b'0';
        } else {
            *digit += 1;
            return;
        }
    }
    digits.insert(0, b'1');
}

/// FNV-1a over UTF-16 code units.
fn hash(s: &str) -> u32 {
    s.encode_utf16()
        .fold(0x811c_9dc5_u32, |h, unit| (h ^ u32::from(unit)).wrapping_mul(16_777_619))
}

fn base36(mut n: u32) -> String {
    let mut out = Vec::new();
    loop {
        out.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

/// mulberry32.
struct Rng(u32);

impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x6D2B_79F5);
        let a = self.0;
        let mut t = (a ^ (a >> 15)).wrapping_mul(1 | a);
        t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
        f64::from(t ^ (t >> 14)) / 4_294_967_296.0
    }

    fn range(&mut self, from: f64, to: f64) -> f64 {
        from + self.next() * (to - from)
    }

    fn integer(&mut self, from: i32, to: i32) -> i32 {
        (f64::from(from) + self.next() * f64::from(to - from + 1)).floor() as i32
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[(self.next() * xs.len() as f64).floor() as usize]
    }

    fn pick_n<'a>(&mut self, xs: &[&'a str], n: usize) -> Vec<&'a str> {
        let mut left = xs.to_vec();
        let mut out = Vec::new();
        while out.len() < n && !left.is_empty() {
            out.push(left.remove((self.next() * left.len() as f64).floor() as usize));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_draw_the_same_svg_as_java_for_every_style() {
        // given
        let fixture = include_str!("../../../tests/fixtures/java/avatars.tsv");
        assert_eq!(fixture.lines().filter(|line| !line.is_empty()).count(), 24);
        for line in fixture.lines().filter(|line| !line.is_empty()) {
            let mut columns = line.splitn(3, '\t');
            let (slug, seed, java) = (columns.next().unwrap(), columns.next().unwrap(), columns.next().unwrap());
            let style = AvatarStyle::from_slug(slug).unwrap();

            // when
            let ours = svg(seed, style);

            // then
            assert_eq!(ours, java, "{slug} avatar of {seed}");
        }
    }

    #[test]
    fn should_round_half_up_like_java_big_decimal() {
        // given / when / then
        assert_eq!(round(0.005, 2), "0.01");
        assert_eq!(round(-0.0, 2), "0");
        assert_eq!(round(-0.001, 2), "0");
        assert_eq!(round(1e-7, 1), "0");
        assert_eq!(round(9.96, 1), "10");
        assert_eq!(round(-2.25, 1), "-2.3");
        assert_eq!(round(42.0, 2), "42");
    }
}

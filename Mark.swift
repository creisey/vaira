import AppKit

enum Mark {
    static func draw(center c: NSPoint, radius r: CGFloat, ringWidth: CGFloat, vWidth: CGFloat,
                     track: NSColor?, ring: NSColor, letter: NSColor) {
        if let track = track {
            let full = NSBezierPath()
            full.appendArc(withCenter: c, radius: r, startAngle: 0, endAngle: 360)
            full.lineWidth = ringWidth
            track.setStroke()
            full.stroke()
        }
        let arc = NSBezierPath()
        arc.appendArc(withCenter: c, radius: r, startAngle: 90, endAngle: 180, clockwise: true)
        arc.lineWidth = ringWidth
        arc.lineCapStyle = .round
        ring.setStroke()
        arc.stroke()

        let v = NSBezierPath()
        v.move(to: NSPoint(x: c.x - 0.41 * r, y: c.y + 0.36 * r))
        v.line(to: NSPoint(x: c.x, y: c.y - 0.42 * r))
        v.line(to: NSPoint(x: c.x + 0.41 * r, y: c.y + 0.36 * r))
        v.lineWidth = vWidth
        v.lineCapStyle = .round
        v.lineJoinStyle = .round
        letter.setStroke()
        v.stroke()
    }

    static func menuBarImage() -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
            draw(center: NSPoint(x: 9, y: 9), radius: 7.2, ringWidth: 1.5, vWidth: 1.7,
                 track: nil, ring: .black, letter: .black)
            return true
        }
        image.isTemplate = true
        return image
    }
}

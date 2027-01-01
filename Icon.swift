// Build-time vector drawing. No remote artwork or icon dependencies.
import AppKit
let directory = URL(fileURLWithPath: CommandLine.arguments[1])
for size in [16,32,128,256,512] {
    for density in [1,2] {
        let pixels = size*density
        let bitmap = NSBitmapImageRep(bitmapDataPlanes:nil, pixelsWide:pixels, pixelsHigh:pixels,
            bitsPerSample:8, samplesPerPixel:4, hasAlpha:true, isPlanar:false,
            colorSpaceName:.deviceRGB, bytesPerRow:0, bitsPerPixel:0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep:bitmap)!
        let scale = CGFloat(pixels)/100
        NSGraphicsContext.current!.cgContext.scaleBy(x:scale,y:scale)
        let tile = NSBezierPath(roundedRect:NSRect(x:5,y:5,width:90,height:90),xRadius:21,yRadius:21)
        NSGradient(starting:NSColor(srgbRed:0.07,green:0.60,blue:0.54,alpha:1),
                   ending:NSColor(srgbRed:0.02,green:0.16,blue:0.23,alpha:1))!.draw(in:tile,angle:250)
        let shield = NSBezierPath()
        shield.move(to:NSPoint(x:50,y:81))
        shield.line(to:NSPoint(x:77,y:70))
        shield.curve(to:NSPoint(x:50,y:18),controlPoint1:NSPoint(x:77,y:42),controlPoint2:NSPoint(x:72,y:31))
        shield.curve(to:NSPoint(x:23,y:70),controlPoint1:NSPoint(x:28,y:31),controlPoint2:NSPoint(x:23,y:42))
        shield.close()
        shield.lineWidth = 5
        shield.lineJoinStyle = .round
        NSColor.white.setStroke()
        shield.stroke()
        NSColor(srgbRed:0.56,green:1,blue:0.84,alpha:1).setFill()
        NSBezierPath(ovalIn:NSRect(x:39,y:42,width:22,height:22)).fill()
        NSGraphicsContext.current = nil
        let suffix = density == 1 ? "" : "@2x"
        try bitmap.representation(using:.png,properties:[:])!.write(to:directory.appendingPathComponent("icon_\(size)x\(size)\(suffix).png"))
    }
}

#!/usr/bin/env python3
"""Build assets/trace-agentic-banner.svg: an outlined-text SVG in the MHL · 42 brand system.

Expects the branding repo (https://github.com/mhl42/branding) checked out at BRANDING, with
Inter converted from woff2 to ttf (fontTools + brotli). Text is outlined to paths so the banner
renders identically on GitHub without web fonts. MIT licensed (see LICENSE.md); the brand assets
it embeds are reserved (see NOTICE.md).
"""
import os, sys
BRANDING = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/repos/branding')
FONTDIR = sys.argv[2] if len(sys.argv) > 2 else BRANDING + '/fonts'
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'assets', 'trace-agentic-banner.svg')
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

INK, PAPER, GOLD = "#0E1116", "#FAF6EE", "#F5C518"
FONTS = {
    'xb': TTFont(FONTDIR + '/Inter-ExtraBold.ttf'),
    'rg': TTFont(FONTDIR + '/Inter-Regular.ttf'),
    'md': TTFont(FONTDIR + '/Inter-Medium.ttf'),
    'mono': TTFont('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf'),
}

def kern_table(font):
    k = {}
    if 'GPOS' not in font: return k
    try:
        for lookup in font['GPOS'].table.LookupList.Lookup:
            for st in lookup.SubTable:
                if getattr(st, 'LookupType', lookup.LookupType) != 2: continue
                if st.Format == 1:
                    firsts = st.Coverage.glyphs
                    for i, ps in enumerate(st.PairSet):
                        for pvr in ps.PairValueRecord:
                            v = pvr.Value1.XAdvance if pvr.Value1 and hasattr(pvr.Value1, 'XAdvance') else 0
                            if v: k.setdefault((firsts[i], pvr.SecondGlyph), v)
                elif st.Format == 2:
                    firsts = st.Coverage.glyphs
                    c1, c2 = st.ClassDef1.classDefs, st.ClassDef2.classDefs
                    for g1 in firsts:
                        cls1 = c1.get(g1, 0)
                        for g2, cls2 in c2.items():
                            rec = st.Class1Record[cls1].Class2Record[cls2]
                            v = rec.Value1.XAdvance if rec.Value1 and hasattr(rec.Value1, 'XAdvance') else 0
                            if v: k.setdefault((g1, g2), v)
    except Exception:
        pass
    return k

KERN = {n: kern_table(f) for n, f in FONTS.items()}

def text_path(text, font_key, size, x, y, tracking=0.0, fill=INK, opacity=1.0, kern=True):
    """Return an SVG <path> for `text` with baseline at (x,y). tracking in em."""
    font = FONTS[font_key]; upem = font['head'].unitsPerEm
    scale = size / upem
    cmap = font.getBestCmap(); gs = font.getGlyphSet(); hmtx = font['hmtx']
    d = []; cx = x
    glyphs = [cmap.get(ord(ch), cmap.get(ord('?'))) for ch in text]
    for i, gname in enumerate(glyphs):
        pen = SVGPathPen(gs)
        gs[gname].draw(TransformPen(pen, (scale, 0, 0, -scale, cx, y)))
        d.append(pen.getCommands())
        adv = hmtx[gname][0]
        if kern and i + 1 < len(glyphs):
            adv += KERN[font_key].get((gname, glyphs[i + 1]), 0)
        cx += adv * scale + tracking * size
    op = f' fill-opacity="{opacity}"' if opacity < 1 else ''
    return f'<path d="{" ".join(d)}" fill="{fill}"{op}/>', cx

W, H = 1400, 420
parts = []
a = parts.append
a(f'<svg width="{W}" height="{H}" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="t d">')
a('<title id="t">TRACE for Agentic AI</title>')
a('<desc id="d">README banner: TRACE for Agentic AI, a threat modelling methodology adapted from TRACE by Oak Security, published by MHL · 42.</desc>')
# paper plate with hairline
a(f'<rect x="1" y="1" width="{W-2}" height="{H-2}" rx="22" fill="{PAPER}"/>')
a(f'<rect x="1" y="1" width="{W-2}" height="{H-2}" rx="22" fill="none" stroke="{INK}" stroke-opacity="0.22" stroke-width="2"/>')

LX = 72
# eyebrow (mono, uppercase, tracked)
p, _ = text_path("MHL · 42   ·   THREAT MODELLING METHODOLOGY", 'mono', 15, LX, 92, tracking=0.12, fill=INK, opacity=0.48)
a(p)
# gold rule under eyebrow: the single gold element on this surface is the dot on the tile, so keep this Ink
a(f'<rect x="{LX}" y="108" width="56" height="3" fill="{INK}"/>')
# heading
p, endx = text_path("TRACE for Agentic AI", 'xb', 96, LX - 4, 208, tracking=-0.045, fill=INK)
a(p)
# subheading
p, _ = text_path("Threat actors · Roles · Assets · Critical invariants · Edges", 'md', 27, LX, 262, tracking=-0.01, fill=INK, opacity=0.68)
a(p)
p, _ = text_path("Designed by Dr. Stefan Beyer. Optional phases for systems that read, decide and act.", 'rg', 23, LX, 300, fill=INK, opacity=0.68)
a(p)
# hairline divider
a(f'<rect x="{LX}" y="332" width="{W - LX - 380}" height="1" fill="{INK}" fill-opacity="0.14"/>')
# caption strip (mono)
p, _ = text_path("ADAPTED FROM TRACE BY OAK SECURITY · CC BY 4.0   ·   MITRE ATLAS 2026.08   ·   NIST AI RMF 1.0   ·   NIST AI 600-1", 'mono', 13, LX, 366, tracking=0.10, fill=INK, opacity=0.48)
a(p)

# the tile mark (Element 42), outline only, gold dot top-right — from logos/03-mark-no-phrase-light.svg
import re
mark = open(BRANDING + '/logos/03-mark-no-phrase-light.svg').read()
inner = re.search(r'<svg[^>]*>(.*)</svg>', mark, re.S).group(1)
# mark viewBox 0 0 240 240 (tile 200x200 at 20,20); render at 250px on the right, vertically centred
S = 250 / 240
a(f'<g transform="translate({W - 72 - 250 - 20*S + 20*S:.1f} {(H - 250) / 2:.1f}) scale({S:.4f})">{inner}</g>')
a('</svg>')

svg = "\n".join(parts)
open(OUT, 'w').write(svg)
print(len(svg), 'bytes; heading ends at x=%.0f' % endx)

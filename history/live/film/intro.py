"""Editorial motion design. Francisco Angulo de Lafuente. MIT."""
from pathlib import Path
import film
a=Path('intro')
im=film.draw_scene(0,.1)

# The optical shell occupies its own rotating masked layer.
from PIL import Image,ImageChops
crop=(890,75,1790,975)
lens=im.crop(crop)
bg=film.background.crop(crop)
diff=ImageChops.difference(lens,bg).convert('L').point(lambda l:255 if l>3 else 0)
diff.paste(0,(0,0,900,60))
diff.paste(0,(0,872,900,900))
im.paste(film.background.crop((890,135,1790,947)),(890,135))
im.quantize(192,dither=Image.Dither.NONE).save(a/'assets/title.png')
lens.putalpha(diff)
lens.save(a/'assets/lens.png')
(a/'SPEC.md').write_text("""# A question of time
The film follows one bit from a choice to a measurement. The first 183 frames at 24 fps open on the author and a three-register engraving. Keep the 1920 by 1080 field fixed. Move the lens by 48 degrees in 7.625 seconds. Use mint for the travelling register, gold for the comparison and coral for refusal. The core edit uses 17 further procedural sequences with a nine-frame dip at each cut. Numerals use the experiment tables. No stock or broadcast footage.
""")
(a/'index.html').write_text("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Quantum Ghost Live</title>
<style>body{margin:0;background:#061021}#main{position:relative;width:1920px;height:1080px;overflow:hidden}</style>
<script src="assets/gsap.min.js"></script></head>
<body><div id="main" data-composition-id="main" data-width="1920" data-height="1080" data-start="0" data-duration="7.625">
<div id="opening" data-composition-id="opening" data-start="0" data-duration="7.625" data-width="1920" data-height="1080" data-track-index="1" data-track-kind="graphics" data-composition-src="compositions/opening.html"></div>
</div><script>window.__timelines=window.__timelines||{};window.__timelines["main"]=gsap.timeline({paused:true});</script></body></html>""")
(a/'compositions/opening.html').write_text("""<template>
<style>#opening{position:absolute;inset:0;background:#061021;overflow:hidden}#title{position:absolute;inset:0;width:1920px;height:1080px}#lens{position:absolute;left:890px;top:75px;width:900px;height:900px;clip-path:circle(47.8%)}</style>
<div id="opening" data-composition-id="opening" data-width="1920" data-height="1080" data-start="0" data-duration="7.625">
<img id="title" alt="Quantum Ghost Live by Francisco Angulo de Lafuente" src="assets/title.png" data-layout-allow-overlap>
<img id="lens" alt="" src="assets/lens.png" data-layout-allow-overlap data-layout-allow-overflow>
</div><script>
const tl=gsap.timeline({paused:true});
tl.fromTo("#opening",{opacity:0},{opacity:1,duration:.64,ease:"sine.inOut"},0);
tl.fromTo("#lens",{rotation:0},{rotation:48,duration:7.625,ease:"none"},0);
tl.to("#opening",{opacity:0,duration:.38,ease:"sine.inOut"},7.245);
window.__timelines=window.__timelines||{};window.__timelines["opening"]=tl;
</script></template>""")

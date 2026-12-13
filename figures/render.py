"""Reproduce the two explanatory figures with Pillow and two caller-supplied fonts. MIT."""
from PIL import Image,ImageDraw,ImageFont
from pathlib import Path
from functools import lru_cache
import sys
root=Path(__file__).parent
ink='#10283b'; green='#0b645c'; pale='#ddf2eb'; orange='#9a3e1a';warm='#ffe9db';paper='#f7f9fa';fog='#e5edf1'; gray='#455e70'
@lru_cache(None)
def font(size,b):return ImageFont.truetype(sys.argv[1+b],size)
def text(x,y,s,size=21,b=0,c=ink,a='lm',maxw=None):
    f=font(size,b)
    x0,y0,x1,y1=g.textbbox((x,y),s,font=f,anchor=a)
    assert min(x0,y0)>=0 and x1<1200 and y1<458 and (maxw is None or x1-x0<=maxw),s
    g.text((x,y),s,font=f,fill=c,anchor=a)
def start(heading,n):
    global g,im
    im=Image.new("RGB",(1200,458),paper)
    g=ImageDraw.Draw(im)
    g.rectangle((0,0,1200,108),fill=ink)
    text(35,28,"QUANTUM GHOST    /    QGO1     +     RESEARCH  1.0",17,1,'#80e7ce')
    text(35,72,heading,34,1,'white')
    text(1164,34,f'{n+1:02d}   /   04',18,1,'white','rm')
    g.line((36,399,1164,399),fill='#bfd0d7',width=2)
    text(36,428,'Francisco Angulo de Lafuente    /    MIT',16,1,green)
    text(1164,428,'Synthetic data    /    Trusted local host',16,0,gray,'rm')
def save(name,images):
    ims=[x.quantize(128,method=Image.Quantize.MEDIANCUT,dither=Image.Dither.NONE) for x in images]
    ims[0].save(root/(name+'.gif'),save_all=True,append_images=ims[1:],loop=0,duration=[4000,3800,3800,5200],disposal=2,optimize=False)
objects=[]
for n in range(4):
    start("One object, one authorization, 257 authenticated chunks",n)
    for i,(tag,title,sub) in enumerate([('01    /    SENDER','Encrypt','Fresh master key'),('02    /    ESCROW','Two witnesses','Separate ticket keys'),('03    /    CONSENT','Verify locally','Four signed roles'),('04    /    RECIPIENT','Authenticate','All chunks in RAM')]):
        x=36+i*287
        current=i==n
        g.rounded_rectangle((x,137,x+267,270),radius=10,fill=green if current else fog)
        text(x+17,165,tag,16,1,'#b1f4dd' if current else gray)
        text(x+17,205,title,25,1,'white' if current else ink,maxw=230)
        text(x+17,243,sub,19,0,'white' if current else gray,maxw=233)
    for i in range(257):
        xx=36+4.38*i
        g.rectangle((xx,294,xx+2.7,312),fill=green if i< [1,64,160,257][n] else '#b3c9ce')
    text(36,354,[
        'A new key protects every chunk. The sender retains access to the original input.',
        'Two ticket keys exist before approval. The sender never needs their combination.',
        'A verified request binds the object, the selected pair and the fresh transcript.',
        'One permit covers the full object. There is no separate veto on a later chunk.'][n],23,1,green,maxw=1110)
    objects.append(im)
save("object",objects)
copies=[]
for n in range(4):
    start("Can a session copy continue?",n)
    for i,(name,subtitle) in enumerate([('Client A','Initial request'),('Client B','Copied request')]):
        y=131+i*98
        g.rounded_rectangle((36,y,298,y+82),radius=10,fill=fog)
        text(56,y+25,name,22,1)
        text(56,y+56,subtitle,18,0,gray)
        mode=[['Registered device','Different device'],['Registered device','Registered device'],['Registered device','Registered device'],['Original verifier','Restored verifier']][n][i]
        result=[['Accepted','Refused'],['First  /  accepted','Second  /  refused'],['Second  /  refused','First  /  accepted'],['Accepted','Replay accepted']][n][i]
        ok='accepted' in result.lower()
        for x in (318,780):
            g.line((x,y+41,x+68,y+41),fill=gray,width=3)
            g.polygon([(x+68,y+41),(x+57,y+35),(x+57,y+47)],fill=gray)
        text(583,y+40,mode,23,1,ink,'mm')
        g.rounded_rectangle((873,y,1163,y+82),radius=10,fill=pale if ok else warm)
        text(1018,y+40,result,22,1,green if ok else orange,'mm',268)
    text(36,354,[
        'Only the registered credential passed the virtual WebAuthn check.',
        'If both clients can use that credential, the first valid answer consumes the challenge.',
        'Reversing the submission order lets the copy win. Personal identity is not proven.',
        'Restoring pending verifier state can make a consumed response valid again.'][n],22,1,orange if n>=2 else green,maxw=1120)
    copies.append(im)
save("copy",copies)

"""Quantum Ghost Live • original scientific illustrations by Francisco Angulo de Lafuente.
All geometry is illustrative. Charts use the accompanying measured data. MIT.
"""
from pathlib import Path
import math, json, os, sys, subprocess
import numpy as np
from PIL import Image,ImageDraw,ImageFont,ImageChops
from functools import lru_cache
import imageio_ffmpeg
import cv2
cv2.setNumThreads(1)
W,H=1920,1080
pi=math.pi
TAU=2*pi
sin,cos=math.sin,math.cos
cuts=json.loads(Path("cues.json").read_text(encoding="utf-8"))
repo=Path('repo')
obs=json.loads((repo/"evidence/audit/numeric.json").read_text())
matrix=json.loads((repo/"evidence/regression/matrix.txt").read_text())["totals"]
counts=json.loads((repo/"evidence/detached.json").read_text())
gold='#F4BC76'; white='#F3F4E9'; mint='#74E8CC'; light='#AAC3CC'; dim='#415D6C'; coral='#F58A79'; ink='#061021'
@lru_cache(None)
def font(f,n):
    files={'s':'georgia','i':'georgiai','r':'segoeui','b':'seguisb','m':'consola'}
    return ImageFont.truetype('C:/Windows/Fonts/'+files[f]+'.ttf',int(n))
def label(x,y,t,n=32,col=white,f='r',a='lm'):
    d.text((int(x),int(y)),str(t),fill=col,font=font(f,n),anchor=a)
def line(pts,c=dim,w=2):
    d.line(pts,fill=c,width=w,joint='curve')
def ring(x,y,r,c=dim,w=2,fill=None):
    d.ellipse((x-r,y-r,x+r,y+r),outline=c,width=w,fill=fill)
def ease(x):
    x=max(0,min(1,x))
    return x*x*(3-2*x)
def rgb(c):return np.array(list(bytes.fromhex(c[1:])))
def bg():
    y,x=np.mgrid[0:H,0:W].astype('f')
    z=np.exp(-((x-1350)**2/535000+(y-434)**2/373000))
    cloud=np.exp(-((x-300)**2/420000+(y-880)**2/157000))
    a=np.stack([6+3*z+9*cloud,15+29*z+5*cloud,30+32*z+7*cloud],axis=2)
    a+=np.random.default_rng(1166).normal(0,1.3,(H,W,1))
    image=Image.fromarray(np.uint8(a.clip(0,255)))
    draw=ImageDraw.Draw(image)
    for x in range(120,1821,60):
        for y in range(180,920,60):
            draw.point((x,y),fill='#355269')
    return image
background=bg()
@lru_cache(60)
def bead(r,c):
    # Shaded optical shell with a specular rim, equatorial interference and halo.
    scale=2 if r>=18 else 3
    a=max(10,int(r*1.52))
    y,x=np.mgrid[-a*scale:a*scale,-a*scale:a*scale].astype('f')/(r*scale)
    rho=np.hypot(x,y)
    z=np.sqrt(np.clip(1-rho*rho,0,1))
    edge=np.clip(1-np.abs(rho-.965)*9,0,1)**1.5
    L=.62*z-.34*x-.68*y
    shine=np.maximum(0,L)**19
    k=.19+.26*(1-z)+.35*np.maximum(0,L)+.09*np.cos(18*z+3*y)+.26*edge
    k+=.6*np.exp(-((rho-.87)**2)*105)*np.maximum(0,y+x*.6)
    b=k[:,:,None]*rgb(c)+150*shine[:,:,None]+95*edge[:,:,None]
    b=np.where((rho<=1)[:,:,None],b,rgb(c))
    alpha=np.where(rho<1,1,.38*np.exp(-8*(rho-1)))
    rgba=np.concatenate([b,(255*alpha)[:,:,None]],axis=-1).clip(0,255).astype('uint8')
    return Image.fromarray(rgba).resize((2*a,2*a),Image.Resampling.LANCZOS)
def ball(x,y,r=12,c=mint):
    obj=bead(r,c)
    im.paste(obj,(round(x-obj.width/2),round(y-obj.height/2)),obj)
def path(x0,x1,y0,y1,offset,t,c,progress=True):
    pts=[]
    for j in range(171):
        u=j/170
        pts.append((x0+(x1-x0)*u,y0+(y1-y0)*u+offset*sin(pi*u)))
    line(pts,dim,2)
    if progress:
        h=int(170*max(0,min(1,t)))
        line(pts[:h+1],c,4)
        ball(*pts[h],13,c)
def waves(x,y,w,h,t,flip=False):
    for j in range(27):
        off=(j-13)/13
        col=tuple(int(i) for i in np.rint(rgb(mint if not flip else gold)*(.4+.56*(1-abs(off)))))
        pts=[(x+w*u/150,y+sin(u*pi/150)**.7*(off*h*.48+(-1 if flip else 1)*h*.72*sin(4*pi*u/150+t*TAU+off*1.24))) for u in range(151)]
        line(pts,col,2)
def tri(x,y,k,t,locked=False):
    ps=[(x-k,y+.43*k),(x+k,y+.43*k),(x,y-.69*k)]
    for j,(a,b) in enumerate([(0,2),(2,1),(1,0)]):
        p,q=ps[a],ps[b]
        line([p,q],coral if locked and j<2 else dim,3)
        f=(t*2+j*.25)%1
        if not locked:ball(p[0]*(1-f)+q[0]*f,p[1]*(1-f)+q[1]*f,10,mint)
    for j,(x0,y0) in enumerate(ps):
        col=[mint,mint,coral if locked else gold][j]
        ring(x0,y0,85,dim,2)
        ball(x0,y0,64,col)
        label(x0,y0,"ABW"[j],46,white,'b','mm')
        label(x0,y0+(124 if j!=2 else -119),["Sender","Recipient","Custodian"][j],31,col,'b','mm')
    if locked:
        label(x,y+30,"GRANT WITHHELD",26,coral,'m','mm')
def hero(t):
    x,y=1340,525
    for j in range(46):
        k=j/46
        phase=k*TAU+t*TAU
        coords=[]
        for a in range(161):
            u=a*TAU/160
            radius=297+50*cos(3*u+phase)+24*sin(5*u-phase)
            coords.append((x+radius*cos(u)+58*cos(phase),y+radius*.98*sin(u)+38*sin(phase)))
        c=tuple(int(f) for f in (rgb(mint)*(.5+.5*cos(phase))+rgb(gold)*(.5-.5*cos(phase)))*(.3+.59*(.5+.5*cos(phase*2))))
        line(coords,c,2)
    for j in range(3):
        a=j*TAU/3+t*TAU
        ball(x+147*cos(a),y+147*sin(a),66,gold if j==2 else mint)
    label(155,327,'Quantum',125,white,'s')
    label(152,471,'Ghost Live',129,white,'s')
    label(162,639,'Can the last state tell us',50,mint,'i')
    label(162,708,'how we got there?',50,mint,'i')
    label(163,851,'Francisco Angulo de Lafuente',34,light,'b')
def axis(tit,sub):
    label(147,204,tit,72,white,'s')
    label(149,300,sub,35,light)
def bars(t,names,vals,cs):
    for j,(name,val,c) in enumerate(zip(names,vals,cs)):
        y=432+j*(400/(len(names)-1))
        label(155,y,name,37,white,'b')
        line([(620,y),(1500,y)],dim,3)
        frac=ease((t-j*.12)/.28)
        last=620+val*880*frac
        if frac>0:
            line([(620,y),(last,y)],c,16)
            ball(last,y,20,c)
        if frac>.99:label(1750,y,(f"{100*val:.2f}".rstrip("0").rstrip(".")+"%"),53,c,'s','rm')
    label(620,905,"0",26,light,'m','mm');label(1500,905,"100%",26,light,'m','mm')
def draw_scene(i,t,thumb=False):
    global im,d
    im=background.copy()
    d=ImageDraw.Draw(im)
    tag=['SCIENTIFIC FILM','STATE COMPARISON','MODEL','PHASE ENCODING','IDEAL SNAPSHOT','CIRCUIT','FOUR INPUT BITS','ISOLATION BOUND','IDEAL SCORES','CONTROL','SIMULATED NOISE','SOFTWARE','CUSTODY','DENIAL','INTEROPERABILITY','CONTROLS','DETACHED OBJECT','QUORUM PROFILE','QUORUM TESTS','OPEN RESEARCH'][i]
    label(144,79,'QUANTUM GHOST LIVE    /    '+tag,26,mint,'m')
    label(1776,79,'0'+str(i+1) if i<9 else str(i+1),28,white,'m','rm')
    line([(145,122),(1775,122)],dim,1)
    line([(145,960),(1775,960)],dim,1)
    label(145,1006,'FRANCISCO ANGULO DE LAFUENTE',23,light,'m')
    label(1776,1006,'QGL   /   RESEARCH   •   1.0.0',23,light,'m','rm')
    if i==0:hero(t)
    elif i in (1,9):
        axis(['Two paths, one state','Direct preparation'][i==9],['Different histories can leave identical evidence.','With both inputs known, the same endpoint can be prepared directly.'][i==9])
        x=286
        for j,c in enumerate([mint,gold]):
            path(x,1550,627,627,(-1+2*j)*175,ease(t*1.37),c)
        ball(x,627,45);ball(1550,627,81,white)
        label(865,393,'Live exchange',32,mint,'b','mm')
        label(865,862,'Direct route',32,gold,'b','mm')
        label(1550,761,'Same state',31,white,'b','mm')
        if t>.7:label(887,626,'Trace distance   0',42,white,'s','mm')
    elif i==2:
        axis('Three quantum registers','Two local choices arrive after preparation.')
        for j,x0 in enumerate([440,883,1462]):
            ring(x0,580,172+14*sin(TAU*t+j),dim)
            ball(x0,580,119,gold if j==1 else mint)
            label(x0,577,'AMB'[j],72,white,'s','mm')
        line([(270,794),(270,823),(1053,823),(1053,794)],mint,3)
        label(668,885,'Alice',38,mint,'b','mm');label(1462,885,'Bob',38,mint,'b','mm')
        label(883,395,'Messenger',28,gold,'m','mm')
    elif i==3:
        axis('One hidden bit','The two encodings differ in the relative sign of the second term.')
        for j in range(2):
            y=493+270*j
            label(165,y,'c = '+str(j),46,[mint,gold][j],'m')
            label(445,y,'|000> '+['+','−'][j]+' |111>',49,white,'m')
            waves(950,y,755,100,t,j)
        label(164,907,'Schematic phase comparison    /    Common factor 1/√2 omitted',25,light,'m')
    elif i==4:
        axis('What can a snapshot reveal?','Trace distance between encodings at the ideal gate boundaries')
        for j,(x0,n) in enumerate(zip([406,958,1516],[1,2,3])):
            for k in range(3):
                x=x0+(k-1)*120
                ring(x,512,50,dim,2)
                if (k+int(3*t))%3<n:ball(x,512,43,gold if j==2 else mint)
            label(x0,650,["One register","Two registers","All three"][j],36,white,'r','mm')
            label(x0,775,'1' if j==2 else '0',98,gold if j==2 else mint,'s','mm')
        label(960,904,'6,400 comparisons    /    Fixed inputs, one observation at a time',27,light,'m','mm')
    elif i==5:
        axis('The travelling register','Four round trips. Each pair of inputs has its own time slot.')
        for j in range(4):
            y=462+126*j
            x0,x1=400,1510
            f=max(0,min(1,t*4-j))
            label(198,y,'0'+str(1+j),31,light,'m')
            path(x0,x1,y,y,-32,min(1,2*f),mint,f>0)
            path(x1,x0,y,y,32,min(1,2*f-1),gold,f>.5)
            if f>0 and f<1:ball(x0+(x1-x0)*(1-abs(f*2-1)),y-32*sin(f*TAU),27,white)
        label(398,370,'Alice',29,mint,'b','mm');label(1510,370,'Bob',29,gold,'b','mm')
    elif i==6:
        axis('One coincidence','A phase reversal occurs where both inputs equal one.')
        for j in range(4):
            x0=664+j*286
            if j==1 and t>.18:d.rounded_rectangle((x0-85,372,x0+85,775),radius=40,outline=gold,width=4)
            for k,s in enumerate(['1101','0110','0100']):
                y=450+125*k
                if j==0:label(176,y,['Alice','Bob','Both'][k],39,white,'b')
                if k<2 or t>.21+j*.04:label(x0,y,s[j],75,gold if j==1 else mint if s[j]=='1' else light,'m','mm')
        if t>.45:label(960,866,'Combined parity   =   starting bit  XOR  1',42,gold,'m','mm')
    elif i==7:
        axis('No communication after the inputs','Any shared quantum state prepared in advance is allowed.')
        for k in range(2):
            x=442+1036*k
            for j in range(5):ring(x,605,105+j*22+5*sin(TAU*t+j),dim)
            ball(x,605,91,[mint,gold][k])
            label(x,605,'AB'[k],62,white,'s','mm')
        label(960,563,'62.5%',112,white,'s','mm');label(960,693,'MAXIMUM SCORE',28,mint,'m','mm')
        label(960,876,'Four uniform input bits on each side',34,light,'r','mm')
    elif i==8:
        axis('Which resource made the difference?','Exact comparison across all 256 pairs of four-bit inputs')
        bars(t,['Isolated maximum','Live quantum','Live classical'],[obs["isolated_success"],1,obs["live_classical"]],[light,mint,gold])
    elif i==10:
        axis('When messages go missing','Correct per attempt, including losses    /    Synthetic noise models')
        bars(t,['Ideal','Mild noise','Loss only','Stress'],[obs["scores"][j]["per_attempt"] for j in ('ideal','mild','loss_only','stress')],[mint,mint,gold,coral])
    elif i in (11,12,13):
        label(155,245,['A question','Three decisions','The missing'][i-11],79,white,'s')
        label(155,344,['of trust','for one object','share'][i-11],79,white,'s')
        for k,txt in enumerate([['Can a document require','a third approval?','No quantum hardware.'],['A offers the object.','B requests release.','W decides independently.'],['A lost share may mean','permanent loss of access.','The sender knows the original.']][i-11]):
            label(163,554+k*71,txt,36,[light,light,gold][k])
        label(163,849,'QGL1   /   SOFTWARE MODEL',26,mint,'m')
        tri(1326,584,325,t,i==13 and t>.24)
    elif i==14:
        axis('One protocol, two implementations','Python and JavaScript    /    ML-KEM-768   +   ML-DSA-65')
        for j in range(28):
            x0=227+(j%7)*114
            y0=445+(j//7)*116
            ring(x0,y0,35,dim)
            if j<ease(t*1.59)*28:ball(x0,y0,30,mint)
        label(570,909,'28 role placements',33,light,'b','mm')
        label(1388,521,str(matrix['recoveries'])+' / 84',100,mint,'s','mm')
        label(1388,643,'Objects recovered',40,white,'b','mm')
        label(1388,767,'Windows   •   Ubuntu on WSL',31,light,'r','mm')
        label(1388,824,'Node   •   Edge   •   Firefox   •   WebKit',28,light,'r','mm')
    elif i==15:
        axis('Testing refusal','Each row contains 28 role placements. Each mark is one expected rejection.')
        for j,name in enumerate(['Sender denied','Recipient denied','Custodian denied','Stale approval','Altered record','Replay']):
            y=407+j*86
            label(156,y,name,33,white,'r')
            for k in range(28):
                x0=586+k*42
                col=gold if (j*28+k)<ease(t*1.58)*168 else dim
                line([(x0-7,y-7),(x0+7,y+7)],col,4)
                line([(x0-7,y+7),(x0+7,y-7)],col,4)
        label(1755,914,str(matrix['blocked'])+' / 168 rejected at the expected step',33,mint,'b','rm')
    elif i==16:
        axis('One capsule, two paths','Only the encrypted object belongs in untrusted storage.')
        for k in range(2):
            y=490+k*263
            label(155,y-20,['Protected channel','Separate storage'][k],39,white,'b')
            label(155,y+44,['68-byte secret capsule','Up to 64 MiB tested'][k],33,[gold,mint][k])
            line([(610,y),(1510,y)],dim,3)
            for j in range([1,22][k]):
                u=(t*1.08+j*.044)%1
                if k: d.rounded_rectangle((612+868*u,y-25,639+868*u,y+25),6,fill=mint if j%2 else '#4B9D9F')
                else:ball(610+900*u,y,32,gold)
        line([(1540,490),(1620,490),(1620,753),(1540,753)],light,3)
        ball(1620,622,62,white)
        label(1620,877,'Verify first',30,mint,'b','mm')
    elif i==17:
        axis('A quorum of witnesses','QGL2   /   All three at setup, any two for release after endpoint approvals')
        absent=int(t*3)%3
        for j,x0 in enumerate([478,960,1442]):
            c=dim if j==absent else mint
            line([(x0,521),(960,768)],c,3)
            ring(x0,513,106,c,3)
            ball(x0,513,77,c)
            label(x0,513,"W"+str(j+1),47,white,"b","mm")
            label(x0,365,"OFFLINE" if j==absent else "APPROVES",28,light if j==absent else mint,"m","mm")
        ball(960,771,72,gold)
        label(960,772,'2 / 3',39,white,'b','mm')
        label(960,906,"Independent approval keys    /    Experimental host policy",29,light,'m','mm')
    elif i==18:
        axis('The cost of redundancy','QGL2   /   Seven hybrid handshakes and 21 fixed-size records')
        for j,(x0,count,caption) in enumerate([(430,'21 / 21','Recovered'),(960,'176 / 176','Rejected as expected'),(1480,'239,288','Protocol bytes')]):
            col=mint if j!=2 else gold
            ring(x0,571,196,dim)
            d.arc((x0-196,375,x0+196,767),-90,-90+359*ease((t-j*.14)*2.1),fill=col,width=7)
            label(x0,570,count,59,white,'s','mm')
            label(x0,850,caption,37,col,'b','mm')
    else:
        if t<.58:
            axis('An experiment you can repeat','Research software   /   MIT license   /   Synthetic data')
            waves(169,563,1556,166,t)
            label(960,816,'Build independently. Compare the results.',54,white,'i','mm')
        else:
            label(960,252,'Quantum Ghost Live',96,white,'s','mm')
            label(960,397,'Francisco Angulo de Lafuente',53,mint,'s','mm')
            label(960,494,'ORCID    0009-0001-1634-7063',32,light,'m','mm')
            label(960,641,'Please credit the original author when you use this work.',39,white,'r','mm')
            label(960,752,'English narration synthesised with Kokoro   /   Original procedural score',30,light,'r','mm')
            label(960,824,'Illustrative graphics   •   Simulations and software tests   •   No hardware trial',28,light,'r','mm')
    return im
def scene(i):
    c=cuts[i]
    count=int(round((c['end']-c['first'])*24))
    path=Path(f"scenes/{i:02}.mp4")
    proc=subprocess.Popen([imageio_ffmpeg.get_ffmpeg_exe(),'-hide_banner','-loglevel','error','-y','-f','rawvideo','-s','1920x1080','-r','24','-pixel_format','rgb24','-i','-','-vf','format=yuv420p','-an','-vcodec','libx264','-threads','2','-crf','16','-preset','veryfast','-movflags','+faststart',str(path)],stdin=subprocess.PIPE)
    for k in range(count):
        pic=draw_scene(i,k/count)
        f=min(1.,(k+1)/9,(count-k)/(24 if i==19 else 9))
        if f<1:pic=Image.blend(Image.new('RGB',(W,H),ink),pic,ease(f))
        proc.stdin.write(pic.tobytes())
    proc.stdin.close()
    if proc.wait():raise RuntimeError('Encode failed')
    print("Scene",i,"completed",flush=True)
def gif(i):
    path=repo/'media'
    name={0:'title',3:'phase',4:'privacy',5:'messenger',6:'example',8:'controls',10:'noise',12:'approval',13:'withheld',14:'interop',15:'negative',16:'capsule',17:'quorum',18:'cost'}[i]
    pic=draw_scene(i,.85 if i else .05)
    pic.save(path/(name+'.png'))
    frames=[]
    for j in range(50):
        t=j/50
        if i not in (0,3,4,5,12,16):t=min(.98,t*1.55)
        a=draw_scene(i,t).resize((896,504),Image.Resampling.LANCZOS)
        if not frames:
            ref=pic.resize((448,252)).quantize(144,method=Image.Quantize.MEDIANCUT)
        frames.append(a.quantize(palette=ref,dither=Image.Dither.NONE))
    frames[0].save(path/(name+'.gif'),save_all=True,append_images=frames[1:],duration=100,loop=0,disposal=1,optimize=True)
    print("Illustration",name,flush=True)
if __name__=="__main__":
    Path('scenes').mkdir(exist_ok=True)
    (repo/'media').mkdir(exist_ok=True)
    if sys.argv[1]=='preview':
        grid=Image.new("RGB",(1440,7*270))
        for i in range(20):
            a=draw_scene(i,.87)
            grid.paste(a.resize((480,270)),((i%3)*480,(i//3)*270))
        grid.save('board.png')
    else:
        from concurrent.futures import ProcessPoolExecutor
        with ProcessPoolExecutor(max_workers=4) as pool:
            if sys.argv[1]=="added":list(pool.map(gif,[17,18]))
            elif sys.argv[1]=='video':list(pool.map(scene,range(1,20)))
            elif sys.argv[1]=='select':list(pool.map(scene,list(map(int,sys.argv[2:]))))
            else:list(pool.map(gif,[0,3,4,5,6,8,10,12,13,14,15,16,17,18]))

"""Original score and documentary edit. Francisco Angulo de Lafuente. MIT."""
import ast, json, math
from pathlib import Path
import numpy as np
from scipy import signal
import soundfile as sf
def script():
    return ast.literal_eval(next(i.value for i in ast.parse(Path("voice.py").read_text(encoding="utf-8")).body if isinstance(i,ast.Assign)))
def stamp(s):
    n=round(s*1000)
    return f"{n//3600000:02}:{n//60000%60:02}:{n//1000%60:02},{n%1000:03}"
rate=24000
frames=0
cuts=[]
subs=[]
track=[]
for i,(title,*parts) in enumerate(script()):
    first=frames/24
    beat=first+(.92 if not i else .45)
    middle=0
    for j,line in enumerate(parts):
        y,sr=sf.read(f"audio/{i:02}-{j}.wav")
        assert sr==rate
        y=signal.sosfilt(signal.butter(2,70,'highpass',fs=rate,output='sos'),y)
        y*=.116/np.sqrt(np.mean(y*y))
        y[:240]*=np.linspace(0,1,240)
        y[-360:]*=np.linspace(1,0,360)
        track.append((int(beat*rate),y))
        end=beat+len(y)/rate
        if j:middle=beat
        words=line.split()
        n=max(1,math.ceil(len(line)/77))
        ix=[0]
        for k in range(1,n):
            target=round(k*len(words)/n)
            ix.append(min(range(target-2,target+3),key=lambda u:abs(u-target)-2.4*(words[u-1][-1] in ',.?!')))
        ix.append(len(words))
        for a,b in zip(ix,ix[1:]):
            t1=beat+(end-beat)*a/len(words)
            t2=beat+(end-beat)*b/len(words)
            import textwrap
            subs.append(f"{len(subs)+1}\n{stamp(t1)} --> {stamp(t2)}\n"+'\n'.join(textwrap.wrap(' '.join(words[a:b]),width=43,break_long_words=False)))
        beat=end+.39
    frames=math.ceil((beat+(.44 if i<19 else 3.3))*24)
    cuts.append(dict(scene=i,title=title,first=first,second=middle,end=frames/24,words=parts))
print("Duration",frames/24, "frames",frames)
Path("cues.json").write_text(json.dumps(cuts,indent=2,ensure_ascii=False),encoding="utf8")
Path("English.srt").write_text("\n\n".join(subs)+"\n",encoding="utf8")
v=np.zeros(frames*1000)
for start,y in track:v[start:start+len(y)]=y
sf.write("voice.wav",np.tanh(v*1.1),rate)
music=np.zeros((len(v),2))
rng=np.random.default_rng(26532)
def note(where,midi,dur,level,attack,pan):
    offset=int(where*rate)
    t=np.arange(min(int(dur*rate),len(v)-offset))/rate
    env=(1-np.exp(-t/attack))*np.exp(-t*3/dur)*np.minimum(1,(dur-t)*3)
    freq=440*2**((midi-69)/12)
    phase=2*np.pi*freq*t
    sig=env*level*(np.sin(phase+.13*np.sin(phase*2.002))+.33*np.sin(phase*.998)+.15*np.sin(phase*3.001))
    music[offset:offset+len(t)]+=sig[:,None]*[pan,1.3-pan]
chords=[[38,45,53,60,64],[34,41,53,57,62],[41,48,55,60,65],[36,43,52,55,62],[38,45,53,57,64],[31,43,50,58,62]]
for k,sec in enumerate(np.arange(.03,len(v)/rate,7.2)):
    chord=chords[k%6]
    for j,m in enumerate(chord):
        note(sec+j*.086,m,12,.028 if j<2 else .013,1.5,rng.uniform(.36,.95))
    for j in [0,2,3,6]:
        if (k+j)%5:note(sec+j*.9,chord[(k+j)%3+2]+12,3,.019,.016,rng.uniform(.24,1))
for c in cuts:
    note(c["first"]+.04,74 if c["scene"]%2==0 else 69,3.8,.016,.018,.56)
music[-rate*3:]*=np.linspace(1,0,rate*3)[:,None]
sf.write('score.wav',music,rate)
mix=np.tanh(v[:,None]*1.18+music*.58)
sf.write('mix.wav',mix,rate)
print('Peak',np.max(abs(mix)),'voice RMS',np.sqrt(np.mean(v**2)),'score RMS',np.sqrt(np.mean(music**2)))

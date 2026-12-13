"""Assemble the original Quantum Ghost Live film. Francisco Angulo de Lafuente. MIT."""
import subprocess,json,shutil,hashlib,sys,re
from pathlib import Path
import cv2,numpy as np
from PIL import Image,ImageDraw
ff="ffmpeg"
cues=json.loads(Path("cues.json").read_text(encoding="utf-8"))
video=Path("repo/media/Quantum-Ghost-Live.mp4")
def info(f):
    return json.loads(subprocess.check_output(["ffprobe","-v","error","-show_streams","-show_format","-of","json",str(f)]))
parts=[Path(f"scenes/{i:02}.mp4") for i in range(len(cues))]
for c,part in zip(cues,parts):
    p=info(part)['streams'][0]
    assert p["width"]==1920 and p["height"]==1080 and int(p["nb_frames"])==round((c["end"]-c["first"])*24),(part,p.get("nb_frames"))
Path("assemble.txt").write_text("".join(f"file '{p.as_posix()}'\n" for p in parts))
subprocess.run([ff,"-nostdin","-loglevel","error","-y","-f","concat","-safe","0","-i","assemble.txt","-i","mix.wav","-i","English.srt","-map","0:v:0","-map","1:a:0","-map","2:s:0","-vf","setpts=N/24/TB,format=yuv420p","-r","24","-c:v","libx264","-preset","fast","-crf","17","-threads","7","-c:a","aac","-filter:a","loudnorm=I=-16:LRA=9:TP=-1.5","-ar","48000","-b:a","192k","-c:s","mov_text","-metadata:s:s:0","language=eng","-metadata:s:a:0","language=eng","-metadata","title=Quantum Ghost Live | Can the last state tell us how we got there?","-metadata","artist=Francisco Angulo de Lafuente","-metadata","comment=Research film. Synthetic English narration with Kokoro. Original procedural score. ORCID 0009-0001-1634-7063","-movflags","+faststart",str(video)],check=True)
streams=info(video)['streams']
assert [s['codec_name'] for s in streams]==['h264','aac','mov_text']
assert int(streams[0]['nb_frames'])==round(cues[-1]["end"]*24) and abs(float(streams[1]['duration'])-cues[-1]["end"])<.1
cap=cv2.VideoCapture(str(video))
canvas=Image.new("RGB",(1152,216*7))
for c in cues:
    j=c["scene"]
    cap.set(cv2.CAP_PROP_POS_MSEC,(c["first"]+.83*(c["end"]-c["first"]))*1000)
    ok,frame=cap.read()
    assert ok and frame.std()>12
    canvas.paste(Image.fromarray(frame[:,:,::-1]).resize((384,216)),((j%3)*384,(j//3)*216))
cap.release()
canvas.save("rendered.jpg",quality=92)
print(video,video.stat().st_size,"bytes",hashlib.sha256(video.read_bytes()).hexdigest())
print("Runtime",streams[0]['duration'],"Frames",streams[0]['nb_frames'])
subprocess.run([ff,"-v","error","-xerror","-i",str(video),"-f","null","-"],check=True)
print("Full decode passed")

"""Quantum Ghost Live. Original film by Francisco Angulo de Lafuente. MIT."""
import os,sys,json
from pathlib import Path
import numpy as np
import soundfile as sf
from kokoro_onnx import Kokoro
from concurrent.futures import ThreadPoolExecutor
lines=[
["Quantum Ghost Live","Suppose I show you the end of a journey.","Could you tell me which route was taken?"],
["The missing history","For a quantum system, the answer can be surprisingly simple.","If two routes produce exactly the same state, no measurement of that state alone can tell them apart."],
["Three registers","So Francisco Angulo de Lafuente asked a different question.","What changes if two people make their choices only after a shared state has been prepared?"],
["A hidden sign","Picture three quantum registers. Alice holds two. Bob holds one.","A single bit is encoded in the relative phase between two parts of their shared state."],
["A partial view","Look at any one register, or even a pair, at a single step in the ideal calculation.","Both values of that hidden bit look exactly alike."],
["The messenger","Now Alice and Bob each receive four random bits.","One of Alice’s registers becomes a messenger. It travels to Bob and back, once for each pair of bits."],
["A worked example","Here, only the second column contains two ones.","That coincidence reverses the sign. Combining the three final readings reveals the change, if we know the starting sign."],
["When the link is silent","What if the two players cannot communicate after receiving their inputs?","Even with prior entanglement, their best possible score in this game is sixty two and a half per cent."],
["The decisive control","The ideal messenger reaches a hundred per cent across all two hundred and fifty six input pairs.","But give a classical messenger the same opportunities to communicate, and it reaches a hundred per cent too."],
["A second route","Bring both inputs together, and we can prepare the very same final state directly.","The experiment tells us when communication matters. It cannot certify a unique journey."],
["What is lost?","Now introduce simulated noise and loss. Count every attempt, including the missing messages.","With mild noise, nearly eighty eight per cent succeed. Under stress, that falls to forty seven per cent."],
["A separate experiment","On ordinary computers, a related question has a practical answer.","Can we make the release of a document depend on a third, independent decision?"],
["Three approvals","The sender encrypts a test document. The recipient receives an encrypted envelope.","A separate custodian holds a temporary share of the key. Each party must approve the same transaction."],
["The cost of a veto","Withhold that last share, and the recipient cannot complete the exchange.","Lose it too soon, and access may be lost for good. The sender must also give up any retained copies."],
["Across platforms","Two implementations use post quantum algorithms for key establishment and signatures.","In twenty eight arrangements of software roles, all eighty four authorised transfers recovered the expected bytes."],
["Testing refusal","Then came one hundred and sixty eight requests that should fail.","Every one was rejected at the expected step. These controlled tests leave a real deployment to be independently assessed."],
["A larger object","For larger objects, only a small, secret capsule needs to pass through the approval process.","The largest test carried sixty four mebibytes of synthetic data."],
["A quorum of witnesses","A second experimental design changes the cost of losing a custodian.","All three witnesses take part in the setup. Once that is complete, any two can authorise release, alongside Alice and Bob."],
["The price of redundancy","With fresh hybrid channels, the new design completed twenty one transfers and rejected all one hundred and seventy six negative cases.","It used nearly a quarter of a million protocol bytes, even for one byte of content."],
["An open experiment","The code, measurements and mathematical argument are open for inspection.","The next step is independent replication. Can another team recover the same results, starting from the specification alone?"],
]
def main():
    out=Path('audio');out.mkdir(exist_ok=True)
    tts=Kokoro("kokoro-v1.0.onnx","voices-v1.0.bin")
    voice=tts.voices["bm_george"]*.74+tts.voices["bm_fable"]*.26
    for i,(title,*parts) in enumerate(lines):
        for j,part in enumerate(parts):
            dest=out/f"{i:02}-{j}.wav"
            if dest.exists():continue
            y,sr=tts.create(part.replace("sixty four mebibytes","sixty four mebby bytes"),voice=voice,speed=0.98,lang="en-gb")
            sf.write(dest,y,sr)
        print(i,flush=True)
if __name__=="__main__":main()

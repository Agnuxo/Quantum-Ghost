# Production notes

**Quantum Ghost Live** · Francisco Angulo de Lafuente · 2026  
[Watch the documentary](../media/Quantum-Ghost-Live.mp4) · [Read the transcript](../media/TRANSCRIPT.md)

The film is an original English explanation with 20 sequences. It runs 261.33 seconds at 24 frames per second in 1920 × 1080. The closing credits acknowledge synthetic narration. There is no affiliation with a broadcaster.

## Editorial sources

- voice.py contains the script and uses a blend of the stock British English Kokoro voices bm_george and bm_fable. No identifiable speaker was cloned. score.py creates the original stereo score, timing and caption file.
- film.py draws the register and channel schematics, charts and GIFs. The curves and coloured shells are illustrations. The charts draw on the experiment in the accompanying repository.
- intro.py produces the opening for Hyperframes 0.9.107. The editable HTML and motion plan are in opening. assemble_film.py encodes the final H.264 movie with AAC audio and selectable English captions.
- The [shot list](cues.json) records the release timings. Each caption group aligns to a spoken passage with word-count interpolation for long phrases.

## Rebuild in a disposable workspace

These are editorial sources. The main scientific reproduction does not use this toolchain. Use a separate Windows workspace with a clean copy of this project in a child folder named repo. Copy the contents of film into the workspace root. Keep the master repository intact. Use Python 3.13 with the local Windows Georgia, Consolas and Segoe UI families. No font files are redistributed.

1. In a separate voice environment install kokoro-onnx 0.4.9 and soundfile. Obtain the public Kokoro v1.0 [model and voices](https://github.com/thewh1teagle/kokoro-onnx/releases/tag/model-files-v1.0) in the workspace root. Run `python voice.py`. The weights and voices are external dependencies. See the [Kokoro model card](https://huggingface.co/hexgrad/Kokoro-82M).
2. In the graphics environment install the versions in requirements.txt, with OpenCV for Python if needed. Install FFmpeg and ffprobe on PATH. Run the following in the workspace root.

~~~sh
python score.py
python film.py preview
python film.py video
python film.py gif
python intro.py
~~~

3. Provide a local copy of gsap.min.js from GSAP 3.15.1 in intro/assets under the [GSAP terms](https://gsap.com/community/standard-license/). The toolkit and its code are separate dependencies. Follow [Hyperframes](https://github.com/heygen-com/hyperframes) setup, check the intro composition and render from inside intro with the options below. Use software encoding.

~~~sh
hyperframes check
hyperframes render --fps 24 --workers 2 --no-browser-gpu --output ../scenes/00.mp4
~~~

4. Return to the workspace root. Run the assembly script after inspecting every shot. It checks the original timing and decodes the final film. If you change the spoken script or synthesiser, adjust the 183-frame opening and 6,272-frame length checks to the new timing. A rerender can differ by platform, font rasteriser, model or codec. Compare the published movie to the manifest for exact bytes.

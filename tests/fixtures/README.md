# Androguard TestActivity APK

This unmodified benign parser test fixture comes from the Androguard v4.1.4 repository.
Its only use here is to exercise the static feature extractor and release model. Tests
read the bytes and never install or execute the application.

- Upstream file [TestActivity.apk](https://github.com/androguard/androguard/blob/v4.1.4/tests/data/APK/TestActivity.apk)
- SHA-256 `3bb32dd50129690bce850124ea120aa334e708eaa7987cf2329fd1ea0467a0eb`
- Upstream [Apache License 2.0](https://github.com/androguard/androguard/blob/v4.1.4/LICENCE-2.0), bundled alongside the fixture

## Synthetic video fixtures

`blue-frame.mp4` and `blue-frame.webm` are half-second, solid-color, silent H.264
and VP8 clips generated for browser playback and byte-for-byte download tests.

```sh
ffmpeg -f lavfi -i color=c=royalblue:s=96x64:d=0.5:r=12 -c:v libx264 -profile:v baseline -pix_fmt yuv420p -movflags +faststart blue-frame.mp4
ffmpeg -f lavfi -i color=c=royalblue:s=96x64:d=0.5:r=12 -c:v libvpx -pix_fmt yuv420p blue-frame.webm
```

# Third-party components

The server imports (does not reimplement) the following principal components:

- **gVisor / netstack**, Google and contributors, Apache License 2.0. Pinned module: `gvisor.dev/gvisor v0.0.0-20261010064756-cd110d9dec04`. https://github.com/google/gvisor — license in `licenses/gvisor-LICENSE.txt`.
- **miekg/dns**, Miek Gieben and contributors, BSD 3-Clause. Pinned module: `github.com/miekg/dns v1.1.68`. https://github.com/miekg/dns — license in `licenses/miekg-dns-LICENSE.txt`.
- Go standard library and toolchain, The Go Authors, BSD-style license. https://go.dev/LICENSE
- Gradle wrapper files, Gradle contributors, Apache License 2.0. https://github.com/gradle/gradle
- Android Gradle plugin and SDK build tools are downloaded at build time under their respective licenses; Android platform APIs are used at runtime.

Other Go module dependencies are pinned in `server/go.mod` and `server/go.sum`. Their license files can be obtained through `go mod download`; review them and the build images before redistributing a production binary. This source archive includes no Go toolchain, Android SDK, Docker runtime image or private signing key. There is no claim that all third-party code was written from scratch.

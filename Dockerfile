# A new base takes the digest `docker buildx imagetools inspect <image>:<tag>` prints.
FROM eclipse-temurin:19-jdk-focal@sha256:6804cd56a346f7e899e872a06823634e55c32ac3eb2e157b06cffe743b0e1e72

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update
RUN apt-get install -y --no-install-recommends ca-certificates
RUN apt-get install -y --no-install-recommends build-essential
RUN apt-get install -y --no-install-recommends wget
RUN apt-get install -y --no-install-recommends curl
RUN apt-get install -y --no-install-recommends git
RUN apt-get install -y --no-install-recommends unzip
RUN apt-get install -y --no-install-recommends rsync
RUN apt-get install -y --no-install-recommends mingw-w64
RUN rm -rf /var/lib/apt/lists/*

# A new version takes the SHA256 of its linux-amd64 archive from https://go.dev/dl/.
ENV GO_VERSION=1.27.3
ENV GO_SHA256=65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40
RUN wget https://golang.org/dl/go${GO_VERSION}.linux-amd64.tar.gz && \
    echo "${GO_SHA256}  go${GO_VERSION}.linux-amd64.tar.gz" | sha256sum -c - && \
    tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz && \
    rm go${GO_VERSION}.linux-amd64.tar.gz
ENV PATH="/usr/local/go/bin:${PATH}"

# Dart SDK: only dart_api_dl.h is needed (the FFI callback glue in the root
# shell includes it). A new version takes the sum in the file beside the archive,
# at its address with .sha256sum after it.
ENV DART_SDK_VERSION=3.4.3
ENV DART_SDK_SHA256=6366ae94486d27a0d450c0d9bb35b181978f700c7a547e98ab50dbc8fb6ecca3
RUN wget -q https://storage.googleapis.com/dart-archive/channels/stable/release/${DART_SDK_VERSION}/sdk/dartsdk-linux-x64-release.zip -O /tmp/dartsdk.zip \
    && echo "${DART_SDK_SHA256}  /tmp/dartsdk.zip" | sha256sum -c - \
    && unzip -q /tmp/dartsdk.zip -d /opt \
    && mv /opt/dart-sdk /opt/dart-sdk-${DART_SDK_VERSION} \
    && ln -s /opt/dart-sdk-${DART_SDK_VERSION} /opt/dart-sdk \
    && rm /tmp/dartsdk.zip

ENV DART_SDK="/opt/dart-sdk"
ENV PATH="${DART_SDK}/bin:${PATH}"
ENV CGO_CFLAGS="-I${DART_SDK}/include"

# Android's C toolchain. A new release takes the version, the archive's name and
# its SHA-1 from https://dl.google.com/android/repository/repository2-3.xml
# ("ndk;27.2.12479018" is r27c), and the SHA-256 of a download that has that SHA-1.
ENV NDK_RELEASE=r27c
ENV NDK_SHA256=59c2f6dc96743b5daf5d1626684640b20a6bd2b1d85b13156b90333741bad5cc
ENV ANDROID_NDK_HOME="/opt/android-ndk-${NDK_RELEASE}"
RUN wget -q https://dl.google.com/android/repository/android-ndk-${NDK_RELEASE}-linux.zip -O /tmp/ndk.zip \
    && echo "${NDK_SHA256}  /tmp/ndk.zip" | sha256sum -c - \
    && unzip -q /tmp/ndk.zip -d /opt \
    && rm /tmp/ndk.zip

WORKDIR /app

# Module files first so the download layer caches until go.mod/go.sum change.
# go.mod replaces github.com/rasky/go-lzo with this local module, which the
# download step reads.
COPY go.mod go.sum ./
COPY third_party/nolzo/go.mod third_party/nolzo/go.mod
COPY third_party/wintun/go.mod third_party/wintun/go.mod
RUN go mod download
COPY . .

# The Makefile is provided live by the -v bind mount at run time (the COPY
# above is a fallback); `docker run <image> <target>` runs `make <target>`
# in /app, e.g. `ffi` or `run-tests`.
ENTRYPOINT ["make"]
CMD ["ffi"]

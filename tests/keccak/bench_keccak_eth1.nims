# The flags nimbus-eth1 builds with, from its `config.nims`:
# - by default, as built from source: for this machine's CPU
# - `-d:disableMarchNative`, as in its portable releases: for any x86-64 CPU

switch("mm", "refc")
switch("threads", "on")
switch("define", "keccakCacheEnabled:true")
switch("passC", "-fno-omit-frame-pointer")

if defined(amd64):
  let march =
    if defined(disableMarchNative): "-mssse3"
    else: "-march=native -mno-avx512f"
  switch("passC", march)
  switch("passL", march)
elif defined(linux) and defined(arm64):
  switch("passC", "-march=armv8-a")
  switch("passL", "-march=armv8-a")

if defined(release) and not defined(windows):
  let lto =
    if defined(clang) or defined(macosx): "-flto=thin"
    else: "-flto=auto -finline-limit=100000"
  switch("passC", lto)
  switch("passL", lto)

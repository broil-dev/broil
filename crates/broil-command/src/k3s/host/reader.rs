// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{paths::Paths, tools::Tool};

pub const READER: &[u8] = br#"umask 077
[ -x /usr/bin/head ] && [ -x /usr/bin/cat ] && [ -x /usr/bin/dd ] || exit 120
while read -r tag nonce a b extra; do
  case $nonce in *[!0-9a-f]*) exit 122 ;; esac
  [ "${#nonce}" -eq 32 ] && [ -z "$extra" ] || exit 122
  case $tag in
  BROIL-STEP)
    case $a$b in *[!0-9]*) exit 122 ;; esac
    case $a in ''|0?*) exit 122 ;; esac
    case $b in ''|0?*) exit 122 ;; esac
    s=$(/usr/bin/head -c "$a"; printf x) || exit 121
    s=${s%x}
    { /usr/bin/head -c "$b" | { /bin/sh -c "$s" 2>/dev/null 8<&- 9<&-; st=$?; /usr/bin/cat >/dev/null; exit "$st"; }
      st=$?; printf '\nBROIL-END %s %s\n' "$nonce" "$st"; } | /usr/bin/dd bs=1048576 iflag=fullblock status=none
    ;;
  BROIL-LOCK)
    case $a.$b in
    host.x|host.s)
      if [ -f '/var/lib/broil/k3s/mutation.lock' ] && [ ! -L '/var/lib/broil/k3s/mutation.lock' ] && { command exec 9<'/var/lib/broil/k3s/mutation.lock'; } 2>/dev/null; then /usr/bin/flock -n -"$b" 9; st=$?; else st=2; fi
      ;;
    cache.x|cache.s)
      if [ -f '/var/cache/broil/k3s/.lock' ] && [ ! -L '/var/cache/broil/k3s/.lock' ] && { command exec 8<'/var/cache/broil/k3s/.lock'; } 2>/dev/null; then /usr/bin/flock -n -"$b" 8; st=$?; else st=2; fi
      ;;
    *) exit 122 ;;
    esac
    printf '\nBROIL-END %s %s\n' "$nonce" "$st" | /usr/bin/dd bs=1048576 iflag=fullblock status=none
    ;;
  *) exit 122 ;;
  esac
done
exit 0
"#;

pub const STATUS_READER_TOOLS: u32 = 120;
pub const STATUS_SCRIPT_READ: u32 = 121;
pub const STATUS_BAD_FRAME: u32 = 122;

pub fn reader_for(paths: &Paths) -> Vec<u8> {
    if paths.prefix().is_empty() {
        return READER.to_vec();
    }
    let text = std::str::from_utf8(READER).expect("the reader is ASCII");
    text.replace("/usr/bin/", &paths.at("/usr/bin/"))
        .replace("/var/", &paths.at("/var/"))
        .into_bytes()
}

pub fn interpreter(paths: &Paths, seconds: u64) -> Vec<Vec<u8>> {
    [
        paths.tool(Tool::Env),
        "-i".to_owned(),
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        "LC_ALL=C".to_owned(),
        paths.tool(Tool::Timeout),
        "-s".to_owned(),
        "KILL".to_owned(),
        seconds.to_string(),
        "/bin/sh".to_owned(),
    ]
    .into_iter()
    .map(String::into_bytes)
    .collect()
}

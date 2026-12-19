#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
base=/config/user-data/blacklist-v3
run=/run/edgeos-blacklist
ipset=/usr/sbin/ipset
mode=${1:---test}
if [[ $# == 0 && ${0##*/} == loadBlackList.sh ]]; then mode=--restore; fi
log(){ echo "$2" >&2; logger -p "user.$1" -t edgeos-blacklist-boot -- "$2" || :; }
die(){ log err "$1"; exit 1; }
[[ $EUID == 0 ]] || die 'Run as root'
case "$mode" in
 --auto)
    python=/opt/bin/python3
    [[ -x $python ]] || python=/usr/bin/python3
    [[ -x $python ]] || die "Python 3 unavailable"
    "$python" -I /config/scripts/edgeos-blacklist.py --auto || die 'Scheduled update failed'
    exit 0 ;;
 --test|--restore) ;;
 *) die 'Use --test, --restore or --auto' ;;
esac
created=()
keep=0
cleanup(){
    rc=$?
    trap - EXIT
    if ((keep)); then
        log err "Check partial swap, retained ${created[*]}"
        rc=1
    else
        for t in "${created[@]}"; do
            "$ipset" destroy "$t" || { log err "Cleanup failed $t"; rc=1; }
        done
    fi
    if ((rc)); then log err "$mode failed"; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
mkdir -p -m 700 "$run"
[[ ! -L $run && $(stat -c '%u:%a' "$run") == 0:700 ]] || die 'Unsafe runtime directory'
exec 9>>"$run/lock"
flock -w 300 9 || die 'Updater lock unavailable'
pattern='"current"[[:space:]]*:[[:space:]]*"([a-f0-9]{64})"'
[[ $(<"$base/index") =~ $pattern ]] || die 'Missing snapshot identifier'
key=${BASH_REMATCH[1]}
[[ $key =~ ^[0-9a-f]{64}$ ]] || die 'Invalid index'
dir=$base/$key
hash=$(cat "$dir/4" "$dir/6" | sha256sum)
[[ ${hash%% *} == "$key" ]] || die 'Snapshot checksum mismatch'
stage(){
    local v=$1 family=$2 size=$3 t=$4 count actual
    "$ipset" -t list "Nets$v-BlackList" >/dev/null
    count=$(wc -l < "$dir/$v")
    ((count>=100 && count<=262144)) || die 'Invalid count'
    "$ipset" create "$t" hash:net family "$family" hashsize "$size" maxelem 262144
    created+=("$t")
    awk -v t="$t" -v v="$v" '
        !/^[0-9a-fA-F:.]+(\/[0-9]+)?$/ || (v==4 && /:/) || (v==6 && !/:/) {exit 1}
        {print "add",t,$0}' "$dir/$v" | "$ipset" restore
    actual=$("$ipset" save "$t" | awk '$1=="add"{n++} END{print n+0}')
    [[ $actual == "$count" ]] || die "IPv$v count mismatch"
    log notice "IPv$v staged $actual"
}
a=eosboot4_$$
b=eosboot6_$$
stage 4 inet 65536 "$a"
stage 6 inet6 131072 "$b"
if [[ $mode == --test ]]; then log notice "Test passed $key, live sets unchanged"; exit 0; fi
keep=1
if ! "$ipset" swap "$a" Nets4-BlackList; then keep=0; die 'IPv4 swap failed'; fi
if ! "$ipset" swap "$b" Nets6-BlackList; then
    "$ipset" swap "$a" Nets4-BlackList || die "IPv4 rollback failed, retained $a"
    keep=0
    die 'IPv6 swap failed, IPv4 reverted'
fi
keep=0
log notice "Restored $key"

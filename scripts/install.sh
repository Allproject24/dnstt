#!/usr/bin/env bash
set -euo pipefail

WORK_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SCRIPT_FILE="$WORK_DIR/$(basename -- "${BASH_SOURCE[0]}")"
SYSTEMD_DIR=/etc/systemd/system
SERVICE=dnstt-server.service
ENV_FILE="$WORK_DIR/dnstt-server.env"
KEY_FILE="$WORK_DIR/server.key"
PUB_FILE="$WORK_DIR/server.pub"
AUTH_CA_KEY="$WORK_DIR/auth_ca.key"
AUTH_CA_PUB="$WORK_DIR/auth_ca.pub"

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

help() {
	cat <<EOF
dnstt-server VPS Installer

Usage: sudo bash $SCRIPT_FILE [install|uninstall|status]
  No argument   Show interactive Install / Uninstall / Status menu.
  install       Install or restart service using saved or prompted settings.
  uninstall     Remove systemd service & NOTRACK rules (keep keys & binary).
  status        Show systemd service status and server public key.
  -h, --help    Show this help.

Place dnstt-server (or dnstt-server-amd64 / dnstt-server-arm64) beside this script.
Settings : $ENV_FILE
Noise Key: $KEY_FILE & $PUB_FILE
EOF
}

ask() {
	local answer
	read -r -p "$1 [$2]: " answer || fail "Input cancelled"
	printf -v "$3" '%s' "${answer:-$2}"
}

detect_binary() {
	local arch cand
	arch="$(uname -m)"
	case "$arch" in
		x86_64|amd64) cand=("dnstt-server" "dnstt-server-amd64") ;;
		aarch64|arm64) cand=("dnstt-server" "dnstt-server-arm64") ;;
		*) cand=("dnstt-server") ;;
	esac
	for c in "${cand[@]}"; do
		if [ -f "$WORK_DIR/$c" ]; then
			chmod +x "$WORK_DIR/$c"
			echo "$c"
			return 0
		fi
	done
	fail "Binary not found in $WORK_DIR (expected dnstt-server, dnstt-server-amd64, or dnstt-server-arm64)"
}

check_host() {
	[ "$(id -u)" = 0 ] || fail "Run as root: sudo bash $SCRIPT_FILE"
	[ "$(uname -s)" = Linux ] || fail "This installer requires Linux with systemd"
	local cmd
	for cmd in systemctl ss ip install stat awk; do
		command -v "$cmd" >/dev/null || fail "Required command not found: $cmd"
	done
}

discover_notrack_bindings() {
	local udp_addr="$1"
	local port="${udp_addr##*:}"
	[ "$port" = "53" ] || return 0
	local host="${udp_addr%:*}"
	host="${host#[}"
	host="${host%]}"

	local iface addr
	if [ -n "$host" ] && [ "$host" != "0.0.0.0" ] && [ "$host" != "::" ]; then
		iface="$(ip -o addr show | awk -v ip="$host" '$4 ~ "^"ip"/" {print $2; exit}')"
		if [ -n "$iface" ]; then
			echo "$host,$iface"
		fi
		return 0
	fi

	ip -o -4 addr show scope global | awk '{split($4,a,"/"); print a[1]","$2}'
	ip -o -6 addr show scope global | awk '{split($4,a,"/"); print a[1]","$2}'
}

apply_notrack() {
	local action="$1"
	shift
	local binding addr iface tool flag
	flag="-A"
	[ "$action" = "stop" ] && flag="-D"

	for binding in "$@"; do
		addr="${binding%%,*}"
		iface="${binding##*,}"
		[ -n "$addr" ] && [ -n "$iface" ] || continue
		case "$addr" in
			0.*|127.*|::|::1) continue ;;
			*:*) tool="ip6tables" ;;
			*) tool="iptables" ;;
		esac
		command -v "$tool" >/dev/null || continue
		if [ "$action" = "start" ]; then
			"$tool" -t raw -C PREROUTING -i "$iface" -d "$addr" -p udp --dport 53 -m comment --comment "dnstt-server" -j CT --notrack 2>/dev/null || \
				"$tool" -t raw -A PREROUTING -i "$iface" -d "$addr" -p udp --dport 53 -m comment --comment "dnstt-server" -j CT --notrack || true
			"$tool" -t raw -C OUTPUT -s "$addr" -p udp --sport 53 -m comment --comment "dnstt-server" -j CT --notrack 2>/dev/null || \
				"$tool" -t raw -A OUTPUT -s "$addr" -p udp --sport 53 -m comment --comment "dnstt-server" -j CT --notrack || true
		else
			"$tool" -t raw "$flag" PREROUTING -i "$iface" -d "$addr" -p udp --dport 53 -m comment --comment "dnstt-server" -j CT --notrack 2>/dev/null || true
			"$tool" -t raw "$flag" OUTPUT -s "$addr" -p udp --sport 53 -m comment --comment "dnstt-server" -j CT --notrack 2>/dev/null || true
		fi
	done
}

if [ "${1:-}" = "__network" ]; then
	shift
	apply_notrack "$@"
	exit 0
fi

do_install() {
	check_host
	local bin
	bin="$(detect_binary)"

	local udp_addr=":53"
	local ns_domain=""
	local route_choice="1"
	local target_addr="127.0.0.1:22"
	local use_socks5="false"
	local proto_mode="standard"
	local use_calibrate="false"
	local use_auth="false"
	local auth_ca_hex=""
	local mtu_val="0"
	local extra_args=""

	if [ -f "$ENV_FILE" ]; then
		# shellcheck disable=SC1090
		source "$ENV_FILE"
		udp_addr="${DNSTT_UDP_ADDR:-:53}"
		ns_domain="${DNSTT_DOMAIN:-}"
		target_addr="${DNSTT_TARGET:-127.0.0.1:22}"
		use_socks5="${DNSTT_SOCKS5:-false}"
		proto_mode="${DNSTT_MODE:-standard}"
		use_calibrate="${DNSTT_CALIBRATE:-false}"
		use_auth="${DNSTT_REQUIRE_AUTH:-false}"
		mtu_val="${DNSTT_MTU:-0}"
		extra_args="${DNSTT_EXTRA_ARGS:-}"
		echo "Memuat konfigurasi dari $ENV_FILE"
	else
		local listen_ip listen_port cal_ans auth_ans
		ask "Listener IP (0.0.0.0 untuk semua interface)" "0.0.0.0" listen_ip
		ask "UDP port" "53" listen_port
		if [ "$listen_ip" = "0.0.0.0" ] || [ -z "$listen_ip" ]; then
			udp_addr=":$listen_port"
		else
			case "$listen_ip" in
				*:*) udp_addr="[$listen_ip]:$listen_port" ;;
				*) udp_addr="$listen_ip:$listen_port" ;;
			esac
		fi

		while [ -z "$ns_domain" ]; do
			ask "NS Domain (mis. t.example.com)" "" ns_domain
		done

		echo "Pilih mode routing upstream:"
		echo "  1) Target TCP tunggal (-target, mis. SSH 127.0.0.1:22 atau V2Ray 127.0.0.1:10000)"
		echo "  2) Built-in SOCKS5 (-socks5, mendukung SSH + V2Ray/Xray sekaligus)"
		ask "Pilihan routing (1/2)" "1" route_choice
		if [ "$route_choice" = "2" ]; then
			use_socks5="true"
		else
			ask "Alamat upstream TCP" "127.0.0.1:22" target_addr
		fi

		ask "Protocol mode (standard / shorttxt / bond)" "standard" proto_mode
		ask "Aktifkan calibration handshake? (y/n)" "n" cal_ans
		[[ "$cal_ans" =~ ^[Yy]$ ]] && use_calibrate="true"
		ask "Aktifkan sessionauth Ed25519? (y/n)" "n" auth_ans
		if [[ "$auth_ans" =~ ^[Yy]$ ]]; then
			use_auth="true"
			if [ ! -f "$AUTH_CA_PUB" ]; then
				ask "Tempel hex auth_ca.pub dari pemilik aplikasi (kosong = buat CA baru)" "" auth_ca_hex
			fi
		fi
		ask "Server KCP MTU (0 = auto 220 byte aman DNS)" "0" mtu_val
	fi

	if [ ! -f "$KEY_FILE" ] || [ ! -f "$PUB_FILE" ]; then
		echo "Membuat Noise X25519 keypair..."
		"$WORK_DIR/$bin" -gen-key -privkey-file "$KEY_FILE" -pubkey-file "$PUB_FILE"
		chmod 600 "$KEY_FILE"
		chmod 644 "$PUB_FILE"
	fi

	if [ "$use_auth" = "true" ] && [ ! -f "$AUTH_CA_PUB" ]; then
		if [ -n "$auth_ca_hex" ]; then
			printf '%s\n' "$auth_ca_hex" > "$AUTH_CA_PUB"
			chmod 644 "$AUTH_CA_PUB"
		else
			echo "Membuat Ed25519 Auth CA keypair baru..."
			"$WORK_DIR/$bin" -gen-auth-ca -auth-ca-key "$AUTH_CA_KEY" -auth-ca-pub "$AUTH_CA_PUB"
			chmod 600 "$AUTH_CA_KEY"
			chmod 644 "$AUTH_CA_PUB"
		fi
	fi

	local notrack_bindings
	notrack_bindings="$(discover_notrack_bindings "$udp_addr" | tr '\n' ' ' | xargs || true)"

	cat > "$ENV_FILE" <<EOF
DNSTT_BINARY=$bin
DNSTT_UDP_ADDR=$udp_addr
DNSTT_DOMAIN=$ns_domain
DNSTT_TARGET=$target_addr
DNSTT_SOCKS5=$use_socks5
DNSTT_MODE=$proto_mode
DNSTT_CALIBRATE=$use_calibrate
DNSTT_REQUIRE_AUTH=$use_auth
DNSTT_MTU=$mtu_val
DNSTT_EXTRA_ARGS="$extra_args"
DNSTT_NOTRACK_BINDINGS="$notrack_bindings"
EOF
	chmod 600 "$ENV_FILE"

	local exec_cmd="$WORK_DIR/$bin -udp $udp_addr -privkey-file $KEY_FILE -ns $ns_domain -mode $proto_mode -mtu $mtu_val"
	if [ "$use_socks5" = "true" ]; then
		exec_cmd="$exec_cmd -socks5"
	else
		exec_cmd="$exec_cmd -target $target_addr"
	fi
	[ "$use_calibrate" = "true" ] && exec_cmd="$exec_cmd -calibrate"
	if [ "$use_auth" = "true" ]; then
		exec_cmd="$exec_cmd -require-auth -auth-ca-pub $AUTH_CA_PUB"
	fi
	[ -n "$extra_args" ] && exec_cmd="$exec_cmd $extra_args"

	local pre_post=""
	if [ -n "$notrack_bindings" ]; then
		pre_post="ExecStartPre=+/bin/bash $SCRIPT_FILE __network start $notrack_bindings
ExecStopPost=+/bin/bash $SCRIPT_FILE __network stop $notrack_bindings"
	fi

	cat > "$SYSTEMD_DIR/$SERVICE" <<EOF
[Unit]
Description=dnstt-server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$WORK_DIR
$pre_post
ExecStart=$exec_cmd
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

	systemctl daemon-reload
	systemctl enable --now "$SERVICE"

	echo ""
	echo "=== dnstt-server aktif ==="
	echo "Service   : $SERVICE"
	echo "Listener  : $udp_addr"
	echo "Domain    : $ns_domain"
	echo "Public Key: $(cat "$PUB_FILE")"
	if [ "$use_auth" = "true" ] && [ -f "$AUTH_CA_PUB" ]; then
		echo "Auth CA   : $(cat "$AUTH_CA_PUB")"
	fi
	echo "Config    : $ENV_FILE"
}

do_uninstall() {
	check_host
	systemctl disable --now "$SERVICE" 2>/dev/null || true
	if [ -f "$ENV_FILE" ]; then
		# shellcheck disable=SC1090
		source "$ENV_FILE"
		if [ -n "${DNSTT_NOTRACK_BINDINGS:-}" ]; then
			# shellcheck disable=SC2086
			apply_notrack stop $DNSTT_NOTRACK_BINDINGS
		fi
	fi
	rm -f "$SYSTEMD_DIR/$SERVICE"
	systemctl daemon-reload
	echo "Service $SERVICE berhasil dihapus (biner & key di $WORK_DIR tetap disimpan)."
}

do_status() {
	systemctl status "$SERVICE" --no-pager || true
	if [ -f "$PUB_FILE" ]; then
		echo "Server Public Key: $(cat "$PUB_FILE")"
	fi
}

case "${1:-}" in
	-h|--help|help) help ;;
	install) do_install ;;
	uninstall) do_uninstall ;;
	status) do_status ;;
	"")
		echo "=== dnstt-server Installer ==="
		echo "1) Install / Restart"
		echo "2) Uninstall"
		echo "3) Status"
		ask "Pilih menu" "1" choice
		case "$choice" in
			1) do_install ;;
			2) do_uninstall ;;
			3) do_status ;;
			*) fail "Pilihan tidak valid: $choice" ;;
		esac
		;;
	*) fail "Argumen tidak dikenal: $1 (gunakan --help)" ;;
esac

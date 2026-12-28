#!/usr/bin/env sh
# Autonomous standalone Docker deployment helper for goauth on any Linux server.
# Works with or without a git checkout; never prints secrets to stdout.
set -eu

IMAGE="${GOAUTH_IMAGE:-goauth:local}"
CONTAINER="${GOAUTH_CONTAINER:-goauth}"
PUBLISH="${GOAUTH_PUBLISH:-127.0.0.1:8080:8080}"
MEMORY="${GOAUTH_MEMORY:-128m}"
CPUS="${GOAUTH_CPUS:-2}"

die() {
	echo "error: $*" >&2
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

abs_path() {
	_ap_p="$1"
	case "$_ap_p" in
		/*) printf '%s\n' "$_ap_p" ;;
		*) printf '%s/%s\n' "$(pwd)" "$_ap_p" ;;
	esac
}

gen_master_key() {
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex 32
		return 0
	fi
	if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
		od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
		printf '\n'
		return 0
	fi
	die "cannot generate APP_MASTER_KEY: install openssl"
}

resolve_env_source() {
	_res_file="$1"
	[ -f "$_res_file" ] || die "env file not found: $_res_file"
	abs_path "$_res_file"
}

check_env_syntax_for_docker() {
	_chk_file="$1"
	_chk_mount="$2"
	if ! tr -d '\r' < "$_chk_file" | cmp -s - "$_chk_file"; then
		if [ "$_chk_mount" = "0" ]; then
			die "$_chk_file contains CRLF line endings; strip CR or pass --mount-env"
		fi
	fi
	if [ "$_chk_mount" = "1" ]; then
		if command -v stat >/dev/null 2>&1; then
			_chk_meta="$(stat -c '%u %g %a' "$_chk_file" 2>/dev/null || true)"
			if [ -n "$_chk_meta" ]; then
				set -- $_chk_meta
				_chk_uid="$1"; _chk_gid="$2"; _chk_mode="$3"
				_chk_other=$(( ${_chk_mode#${_chk_mode%?}} ))
				if [ "$_chk_uid" != "65532" ] && [ "$_chk_gid" != "65532" ] && [ "$_chk_other" -lt 4 ]; then
					echo "warning: container runs as UID/GID 65532 (nonroot); $_chk_file (uid=$_chk_uid gid=$_chk_gid mode=$_chk_mode) may be unreadable — run 'chown root:65532 $_chk_file && chmod 0440 $_chk_file' or omit --mount-env to use --env-file" >&2
				fi
			fi
		fi
		return 0
	fi
	if grep -Eq '^[[:space:]]*export[[:space:]]+' "$_chk_file"; then
		die "$_chk_file contains 'export '; remove 'export ' for docker --env-file or use --mount-env"
	fi
	if grep -Eq "^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=(\"|').*(\"|')[[:space:]]*$" "$_chk_file"; then
		echo "warning: $_chk_file appears to quote values; docker --env-file keeps quotes literally (prefer unquoted values or --mount-env)" >&2
	fi
}

run_goauth() {
	_rg_env="$1"
	_rg_mount="$2"
	_rg_add_host="$3"
	_rg_mode="$4"
	shift 4

	_rg_abs="$(resolve_env_source "$_rg_env")"
	_rg_host_arg=""
	if [ "$_rg_add_host" = "1" ]; then
		_rg_host_arg="--add-host=host.docker.internal:host-gateway"
	fi

	if [ "$_rg_mode" = "detach" ]; then
		if [ "$_rg_mount" = "1" ]; then
			docker run -d --name "$CONTAINER" --restart unless-stopped \
				--read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
				--memory="$MEMORY" --memory-swap="$MEMORY" --cpus="$CPUS" \
				${_rg_host_arg:+"$_rg_host_arg"} \
				-p "$PUBLISH" -v "$_rg_abs:/config/.env:ro" -e ENV_FILE=/config/.env "$IMAGE" "$@" >/dev/null
		else
			docker run -d --name "$CONTAINER" --restart unless-stopped \
				--read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
				--memory="$MEMORY" --memory-swap="$MEMORY" --cpus="$CPUS" \
				${_rg_host_arg:+"$_rg_host_arg"} \
				-p "$PUBLISH" --env-file "$_rg_abs" "$IMAGE" "$@" >/dev/null
		fi
		return 0
	fi

	if [ "$_rg_mount" = "1" ]; then
		docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
			${_rg_host_arg:+"$_rg_host_arg"} \
			-v "$_rg_abs:/config/.env:ro" -e ENV_FILE=/config/.env "$IMAGE" "$@"
	else
		docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
			${_rg_host_arg:+"$_rg_host_arg"} \
			--env-file "$_rg_abs" "$IMAGE" "$@"
	fi
}

cmd_init_env() {
	force=0
	out=""
	while [ $# -gt 0 ]; do
		case "$1" in
			--force) force=1 ;;
			-*) die "unknown option: $1" ;;
			*) out="$1" ;;
		esac
		shift
	done
	[ -n "$out" ] || die "usage: $0 init-env <path/to/.env> [--force]"
	if [ -e "$out" ] && [ "$force" != "1" ]; then
		die "$out already exists (pass --force to overwrite)"
	fi
	mkdir -p "$(dirname "$out")"
	key="$(gen_master_key)"
	umask 077
	if [ -f ".env.example" ]; then
		awk -v k="$key" '{
			if ($0 ~ /^APP_MASTER_KEY=/) { print "APP_MASTER_KEY=" k; next }
			print
		}' .env.example > "$out"
	else
		cat > "$out" <<EOF
DATABASE_URL=postgres://goauth:CHANGE_ME@127.0.0.1:5432/goauth?sslmode=require
ISSUER=https://auth.example.com
BASE_URL=https://auth.example.com
APP_MASTER_KEY=$key
AUTO_MIGRATE=true
#GOMEMLIMIT=96MiB
#TRUSTED_PROXIES=127.0.0.1/32
#MAILER=smtp
#SMTP_HOST=smtp.example.com
#SMTP_PORT=587
#SMTP_FROM=noreply@example.com
#OIDC_CLIENTS=app
#OIDC_CLIENT_APP_REDIRECT_URIS=https://app.example.com/callback
EOF
	fi
	chmod 600 "$out" 2>/dev/null || true
	echo "initialized $out (APP_MASTER_KEY generated, mode 0600)"
}

cmd_check_env() {
	need_cmd docker
	mount_mode=0
	env_file=""
	while [ $# -gt 0 ]; do
		case "$1" in
			--image) shift; [ $# -gt 0 ] || die "--image requires value"; IMAGE="$1" ;;
			--mount-env) mount_mode=1 ;;
			-*) die "unknown option: $1" ;;
			*) env_file="$1" ;;
		esac
		shift
	done
	[ -n "$env_file" ] || die "usage: $0 check-env <path/to/.env> [--image <img>] [--mount-env]"
	check_env_syntax_for_docker "$env_file" "$mount_mode"
	run_goauth "$env_file" "$mount_mode" 0 rm -check-config
}

cmd_migrate() {
	need_cmd docker
	mount_mode=0
	add_host=0
	bootstrap=0
	env_file=""
	while [ $# -gt 0 ]; do
		case "$1" in
			--image) shift; [ $# -gt 0 ] || die "--image requires value"; IMAGE="$1" ;;
			--mount-env) mount_mode=1 ;;
			--add-host-gateway) add_host=1 ;;
			--bootstrap-clients) bootstrap=1 ;;
			-*) die "unknown option: $1" ;;
			*) env_file="$1" ;;
		esac
		shift
	done
	[ -n "$env_file" ] || die "usage: $0 migrate <path/to/.env> [--mount-env] [--add-host-gateway] [--bootstrap-clients]"
	check_env_syntax_for_docker "$env_file" "$mount_mode"
	if [ "$bootstrap" = "1" ]; then
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -migrate -bootstrap-clients
	else
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -migrate
	fi
}

cmd_register_client() {
	need_cmd docker
	mount_mode=0
	add_host=0
	env_file=""
	client_id=""
	redirect_uris=""
	post_logout=""
	app_type="web"
	while [ $# -gt 0 ]; do
		case "$1" in
			--image) shift; [ $# -gt 0 ] || die "--image requires value"; IMAGE="$1" ;;
			--mount-env) mount_mode=1 ;;
			--add-host-gateway) add_host=1 ;;
			--client-id) shift; [ $# -gt 0 ] || die "--client-id requires value"; client_id="$1" ;;
			--redirect-uris) shift; [ $# -gt 0 ] || die "--redirect-uris requires value"; redirect_uris="$1" ;;
			--post-logout-uris) shift; [ $# -gt 0 ] || die "--post-logout-uris requires value"; post_logout="$1" ;;
			--application-type) shift; [ $# -gt 0 ] || die "--application-type requires value"; app_type="$1" ;;
			-*) die "unknown option: $1" ;;
			*) env_file="$1" ;;
		esac
		shift
	done
	[ -n "$env_file" ] || die "usage: $0 register-client <path/to/.env> --client-id <id> --redirect-uris <u1,u2> [--post-logout-uris <u1>] [--application-type web|native]"
	check_env_syntax_for_docker "$env_file" "$mount_mode"
	if [ -n "$post_logout" ]; then
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -register-client -client-id "$client_id" -redirect-uris "$redirect_uris" -post-logout-uris "$post_logout" -application-type "$app_type"
	else
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -register-client -client-id "$client_id" -redirect-uris "$redirect_uris" -application-type "$app_type"
	fi
}

cmd_save_image() {
	need_cmd docker
	need_cmd gzip
	img="${1:-$IMAGE}"
	out="${2:-goauth-image.tar.gz}"
	mkdir -p "$(dirname "$out")"
	docker save "$img" | gzip -c > "$out"
	echo "saved $img to $out"
}

cmd_load_image() {
	need_cmd docker
	archive="${1:-}"
	[ -f "$archive" ] || die "usage: $0 load-image <archive.tar[.gz]>"
	case "$archive" in
		*.tar.gz|*.tgz)
			need_cmd gzip
			gzip -dc "$archive" | docker load
			;;
		*)
			docker load -i "$archive"
			;;
	esac
}

cmd_up() {
	need_cmd docker
	mount_mode=0
	add_host=0
	do_migrate=0
	do_bootstrap=0
	env_file=""
	while [ $# -gt 0 ]; do
		case "$1" in
			--image) shift; [ $# -gt 0 ] || die "--image requires value"; IMAGE="$1" ;;
			--name) shift; [ $# -gt 0 ] || die "--name requires value"; CONTAINER="$1" ;;
			--publish) shift; [ $# -gt 0 ] || die "--publish requires value"; PUBLISH="$1" ;;
			--memory) shift; [ $# -gt 0 ] || die "--memory requires value"; MEMORY="$1" ;;
			--cpus) shift; [ $# -gt 0 ] || die "--cpus requires value"; CPUS="$1" ;;
			--mount-env) mount_mode=1 ;;
			--add-host-gateway) add_host=1 ;;
			--migrate) do_migrate=1 ;;
			--bootstrap-clients) do_bootstrap=1 ;;
			-*) die "unknown option: $1" ;;
			*) env_file="$1" ;;
		esac
		shift
	done
	[ -n "$env_file" ] || die "usage: $0 up <path/to/.env> [options]"
	check_env_syntax_for_docker "$env_file" "$mount_mode"
	run_goauth "$env_file" "$mount_mode" 0 rm -check-config >/dev/null

	if [ "$do_migrate" = "1" ] && [ "$do_bootstrap" = "1" ]; then
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -migrate -bootstrap-clients
	elif [ "$do_migrate" = "1" ]; then
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -migrate
	elif [ "$do_bootstrap" = "1" ]; then
		run_goauth "$env_file" "$mount_mode" "$add_host" rm -bootstrap-clients
	fi

	if docker container inspect "$CONTAINER" >/dev/null 2>&1; then
		docker rm -f "$CONTAINER" >/dev/null
	fi
	run_goauth "$env_file" "$mount_mode" "$add_host" detach

	i=0
	while [ "$i" -lt 30 ]; do
		status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$CONTAINER" 2>/dev/null || echo unknown)"
		case "$status" in
			healthy)
				echo "goauth is running and healthy (container=$CONTAINER, publish=$PUBLISH)"
				return 0
				;;
			exited|dead)
				docker logs --tail 30 "$CONTAINER" >&2 || true
				die "container $CONTAINER exited unexpectedly"
				;;
		esac
		i=$((i + 1))
		sleep 1
	done
	docker logs --tail 30 "$CONTAINER" >&2 || true
	die "container $CONTAINER did not become healthy within 30s"
}

usage() {
	cat <<EOF
Usage: $0 <command> [args]

Commands:
  init-env <file> [--force]         Create external .env template with generated APP_MASTER_KEY
  check-env <file> [opts]           Validate external .env syntax and run -check-config
  migrate <file> [opts]             Run embedded DB migrations (-migrate)
  register-client <file> [opts]     Upsert one OIDC client (-register-client)
  save-image [image] [out.tar.gz]   Export Docker image archive for server transfer
  load-image <archive.tar[.gz]>     Import Docker image archive on target server
  up <file> [opts]                  Validate, optionally migrate/bootstrap, and start container

Common options: --image <img> --mount-env --add-host-gateway
up options:     --name <c> --publish <host:container> --memory <lim> --cpus <n> --migrate --bootstrap-clients
EOF
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 1; }
shift

case "$cmd" in
	init-env) cmd_init_env "$@" ;;
	check-env) cmd_check_env "$@" ;;
	migrate) cmd_migrate "$@" ;;
	register-client) cmd_register_client "$@" ;;
	save-image) cmd_save_image "$@" ;;
	load-image) cmd_load_image "$@" ;;
	up) cmd_up "$@" ;;
	-h|--help|help) usage ;;
	*) die "unknown command: $cmd" ;;
esac

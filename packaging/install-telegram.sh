# Embedded in the versioned bootstrap after release authentication.
install_component_file() {
  if [ -e "$2" ] || [ -L "$2" ]; then
    if [ -L "$2" ] || [ ! -f "$2" ] || ! cmp -s "$1" "$2" || [ "$(stat -c '%u:%g:%a' "$2")" != "0:0:$3" ]; then
      echo "Existing installation differs at $2. Resolve it before installing this release." >&2
      return 1
    fi
    return 0
  fi
  install -o root -g root -m "$3" "$1" "$2"
}
prepare_component_directory() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    if [ -L "$1" ] || [ ! -d "$1" ] || [ "$(stat -c '%U:%G:%a' "$1")" != "$2:$3:$4" ]; then
      echo "Existing directory has unexpected ownership or permissions at $1." >&2
      return 1
    fi
  else
    install -d -o "$2" -g "$3" -m "$4" "$1"
  fi
}

target=/etc/pluto-telegram
prepare_component_directory "$target" root root 755
if ! id pluto-telegram >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pluto-telegram
fi
install_component_file "$WORK/pluto-telegram" /usr/local/bin/pluto-telegram 755

if [ "$ROLE" = backend ]; then
  cat > "$WORK/pluto-telegram.service" <<'TELEGRAM_UNIT'
@BOT_UNIT@
TELEGRAM_UNIT
  install_component_file "$WORK/pluto-telegram.service" /etc/systemd/system/pluto-telegram.service 644
  if [ ! -e "$target/bot.json" ] && [ ! -L "$target/bot.json" ]; then
    cat > "$WORK/bot.json" <<'BOT_CONFIG'
{
  "host": "pluto",
  "bot_token_file": "/etc/pluto-telegram/bot-token",
  "database": "/var/lib/pluto-telegram/jobs.db",
  "helper_socket": "/run/pluto-telegram-helper.sock",
  "operators": [{"user_id": 0, "chat_id": 0, "role": "admin"}]
}
BOT_CONFIG
    install -o pluto-telegram -g pluto-telegram -m 0600 "$WORK/bot.json" "$target/bot.json"
  fi
  if [ ! -e "$target/bot-token" ] && [ ! -L "$target/bot-token" ]; then
    install -o pluto-telegram -g pluto-telegram -m 0600 /dev/null "$target/bot-token"
  fi
  timeout 30 systemctl daemon-reload
  if [ ! -L "$target/bot-token" ] && [ -f "$target/bot-token" ] && [ -s "$target/bot-token" ]; then
    /usr/local/bin/pluto-telegram start-bot
  else
    echo 'Telegram backend prepared. Run sudoedit /etc/pluto-telegram/bot.json /etc/pluto-telegram/bot-token, then sudo pluto-telegram start-bot.'
  fi
else
  cat > "$WORK/pluto-telegram-helper.service" <<'HELPER_UNIT'
@HELPER_UNIT@
HELPER_UNIT
  cat > "$WORK/pluto-telegram-helper.socket" <<'HELPER_SOCKET'
@HELPER_SOCKET@
HELPER_SOCKET
  install_component_file "$WORK/pluto-telegram-helper.service" /etc/systemd/system/pluto-telegram-helper.service 644
  install_component_file "$WORK/pluto-telegram-helper.socket" /etc/systemd/system/pluto-telegram-helper.socket 644
  prepare_component_directory "$target/secrets" root root 700
  prepare_component_directory "$target/profiles" root pluto 750
  prepare_component_directory /var/lib/pluto-indexed-runs pluto pluto 700
  if [ ! -e "$target/helper.json" ] && [ ! -L "$target/helper.json" ]; then
    sindri=''
    for candidate in /usr/local/bin/sindri /usr/bin/sindri; do
      if [ -x "$candidate" ]; then sindri="$candidate"; break; fi
    done
    cat > "$WORK/helper.json" <<HELPER_CONFIG
{
  "pluto_binary": "/usr/local/bin/pluto",
  "pluto_config": "/etc/pluto/config.json",
  "pluto_state": "/var/lib/pluto",
  "pluto_socket": "/run/pluto/control.sock",
  "pluto_user": "pluto",
  "service_manager": "/usr/bin/systemctl",
  "sindri_binary": "$sindri",
  "secrets_directory": "/etc/pluto-telegram/secrets",
  "profiles_directory": "/etc/pluto-telegram/profiles",
  "indexed_runs_directory": "/var/lib/pluto-indexed-runs"
}
HELPER_CONFIG
    install -o root -g root -m 0600 "$WORK/helper.json" "$target/helper.json"
  fi
  timeout 30 systemctl daemon-reload
  /usr/local/bin/pluto-telegram start-helper
  echo 'Pluto executor installed. For a remote backend, configure the private TLS listener in /etc/pluto-telegram/helper.json and run sudo pluto-telegram start-helper.'
fi

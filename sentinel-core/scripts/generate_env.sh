#!/usr/bin/env bash
# Create .env from .env.example with a fresh random value for every secret.
#
#   generate_env.sh [target-directory]
#
# An existing .env is kept: replacing its database passwords would lock the
# services out of their own data. Only secrets it lacks altogether are added,
# since a newer version may need more of them. Values are set by name, not by matching
# placeholder text, and nothing is written if any placeholder would remain.
set -euo pipefail

dir="$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd)"
example="$dir/.env.example"
target="$dir/.env"

new_secret() { # name
  case "$1" in
    SENTINEL_SECRET_KEK) openssl rand -base64 32 ;;
    # Meets the password policy, which wants every character class.
    ADMIN_PASSWORD) printf 'Aa1!%s\n' "$(openssl rand -hex 12)" ;;
    *) openssl rand -hex 32 ;;
  esac
}

if [[ -e "$target" ]]; then
  if grep -qE '^[A-Z_]+=.*(replace-with|change-this)' "$target"; then
    echo "ERROR: $target still contains published example secrets:" >&2
    grep -oE '^[A-Z_]+=.*(replace-with|change-this)' "$target" | cut -d= -f1 | sed 's/^/  /' >&2
    exit 1
  fi
  echo "Keeping existing $target"
  added=""
  while IFS= read -r key; do
    if grep -qE "^(export )?$key=." "$target"; then continue; fi
    command -v openssl >/dev/null || { echo "ERROR: openssl is required" >&2; exit 1; }
    value="$(new_secret "$key")"
    added+="$key=$value"$'\n'
    echo "Added $key, which this version needs"
  done < <(sed -n 's/^\([A-Z_]*\)=replace-with.*/\1/p' "$example")
  if [[ -n "$added" ]]; then
    # The last line may lack its newline.
    if [[ -n "$(tail -c 1 "$target")" ]]; then added=$'\n'"$added"; fi
    printf '%s' "$added" >>"$target"
  fi
  exit 0
fi
command -v openssl >/dev/null || { echo "ERROR: openssl is required" >&2; exit 1; }

umask 077
draft="$(mktemp "$dir/.env.XXXXXX")"
trap 'rm -f "$draft"' EXIT

while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^([A-Z_]+)=replace-with ]]; then
    key="${BASH_REMATCH[1]}"
    value="$(new_secret "$key")"
    line="$key=$value"
  fi
  printf '%s\n' "$line"
done <"$example" >"$draft"

if grep -qE '^[A-Z_]+=.*(replace-with|change-this)' "$draft"; then
  echo "ERROR: .env.example has a placeholder this script does not handle" >&2
  exit 1
fi
mv "$draft" "$target"
trap - EXIT
echo "Created $target with new secrets, readable only by you"

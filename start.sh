#!/bin/sh
# Start Sastrike with Docker in the background and print where to open it.
#
#     ./start.sh            start it
#     ./start.sh --build    start it and rebuild the image first (after `git pull`)
#
# On the first start the address is the one-time link for creating your account, so it does not have
# to be looked up in the container's log. Anything after ./start.sh is passed to `docker compose up`.
# Stop it with `docker compose down`.
#
# To scan folders without zipping them, put them in `projects` here, or name the folder that already
# holds your projects:
#
#     SASTRIKE_PROJECTS=~/code ./start.sh
set -eu

# The one folder Sastrike may read (never write). Worked out as a full path before anything else, so
# that Docker and the New scan screen mean the same folder whatever directory this was started from.
projects="${SASTRIKE_PROJECTS:-}"
if [ -n "$projects" ]; then
    mkdir -p "$projects"
    projects="$(cd "$projects" && pwd)"
fi
cd "$(dirname "$0")"
if [ -z "$projects" ] && ! grep -q '^SASTRIKE_PROJECTS=' .env 2>/dev/null; then
    mkdir -p projects
    projects="$PWD/projects"
fi
if [ -n "$projects" ]; then
    SASTRIKE_PROJECTS="$projects"
    export SASTRIKE_PROJECTS
fi

docker compose up -d "$@"
echo
# The image is up before the web UI inside it is: wait for it, then print its address.
if ! docker compose exec -T sastrike sastrike ui link --wait 120; then
    echo >&2
    echo "Sastrike started, but its link could not be read from the container." >&2
    echo "If the image is older than this folder, rebuild it:  ./start.sh --build" >&2
    echo "The link is also in the log:  docker compose logs sastrike" >&2
    exit 1
fi

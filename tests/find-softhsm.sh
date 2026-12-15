#!/bin/bash

# Copyright © 2024 Mobi - Com Polska Sp. z o.o.
# Author: Małgorzata Olszówka <Malgorzata.Olszowka@stunnel.org>
# Copyright (C) 2013 Nikos Mavrogiannopoulos
# Copyright (C) 2015 Red Hat, Inc.
#
# This is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 3 of the License, or (at
# your option) any later version.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

# Discover dependencies for the SoftHSM tests. Print one path per line,
# including an empty line for each missing dependency.

module_search_paths=(
	"/opt/homebrew"
	"/usr/local/lib/softhsm"
	"/opt/local/lib/softhsm"
	"/usr/lib64/pkcs11"
	"/usr/lib64/softhsm"
	"/usr/lib/x86_64-linux-gnu/softhsm"
	"/usr/lib/softhsm"
	"/usr/lib"
)

module=${SOFTHSM_MODULE:-}
softhsm_tool=${SOFTHSM_TOOL:-}
pkcs11_tool=

if [[ -z "$module" ]]; then
	module=$(find "${module_search_paths[@]}" -type f -name "libsofthsm2.so" \
		-print -quit 2>/dev/null)
elif [[ ! -f "$module" ]]; then
	echo "Invalid SOFTHSM_MODULE: $module" >&2
	exit 1
fi

if [[ -n "$softhsm_tool" && ( ! -f "$softhsm_tool" || ! -x "$softhsm_tool" ) ]]; then
	echo "Invalid SOFTHSM_TOOL: $softhsm_tool" >&2
	exit 1
fi

if [[ -n "$module" ]]; then
	pkcs11_tool=$(command -v pkcs11-tool)
	if [[ -z "$pkcs11_tool" ]]; then
		# Prefer bin dirs over Cellar, which may contain older versions.
		pkcs11_tool=$(find -L /opt/homebrew/bin /usr/local/bin /usr/bin \
			/opt/homebrew/Cellar -type f -name "pkcs11-tool" -print -quit 2>/dev/null)
	fi

	if [[ -n "$pkcs11_tool" && -z "$softhsm_tool" ]]; then
		for tool in /usr/bin/softhsm /usr/local/bin/softhsm2-util \
			/opt/local/bin/softhsm2-util /usr/bin/softhsm2-util /opt/homebrew/bin/softhsm2-util; do
			if [[ -x "$tool" ]]; then
				softhsm_tool=$tool
				break
			fi
		done
	fi
fi

printf '%s\n' "$module" "$pkcs11_tool" "$softhsm_tool"

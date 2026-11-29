#!/usr/bin/env bash
set -euo pipefail

source_dir=/opt/ravicom-hysteria-test/acme/certificates/acme-v02.api.letsencrypt.org-directory/v1115183.hosted-by-vdsina.com
target_dir=/opt/trusttunnel/tls
changed=0

for pair in 'v1115183.hosted-by-vdsina.com.crt:fullchain.pem' 'v1115183.hosted-by-vdsina.com.key:privkey.pem'; do
    source_name=${pair%%:*}
    target_name=${pair#*:}
    source_file=$source_dir/$source_name
    target_file=$target_dir/$target_name
    test -s "$source_file"
    if ! cmp -s "$source_file" "$target_file"; then
        temporary=$target_dir/.${target_name}.new
        install -o root -g trusttunnel -m 0640 "$source_file" "$temporary"
        mv -f "$temporary" "$target_file"
        changed=1
    fi
done

if [ "$changed" -eq 1 ]; then
    openssl x509 -in "$target_dir/fullchain.pem" -noout -checkend 86400 >/dev/null
    systemctl restart trusttunnel-endpoint.service
    systemctl restart trusttunnel-agent.service
fi

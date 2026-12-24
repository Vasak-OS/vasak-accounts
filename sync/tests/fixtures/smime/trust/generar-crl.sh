#!/usr/bin/env bash
# Regenera los fixtures de REVOCACIÓN POR CRL de S/MIME (vasak-accounts#193).
# Aparte de generar.sh a propósito: las claves de CA viven sólo en el mktemp de cada
# corrida, así que regenerar acá no toca (ni vuelve a firmar) los fixtures de confianza.
# Todo es descartable: claves y certs de juguete, sin valor fuera de las pruebas.
# Uso: ./generar-crl.sh   (necesita openssl >= 3.4 por -not_before/-not_after)
#
# Una PKI propia: crl-ca (raíz) -> crl-int (intermedio) y hojas con serial CONOCIDO.
#   hoja A  serial 0xA1B2C3D4E5F60718 (bit alto: el DER lleva un 0x00 de relleno), con CRL-DP
#   hoja B  serial 0x2002, sin CRL-DP
#   hoja C  serial 0x3003, bajo el intermedio (emisor directo != ancla)
# Fechas: las CRLs "frescas" valen del 2026-01-02 al 2046-01-01 (frescas hoy y al NOW de las
# pruebas); las "vencidas" terminan el 2026-06-01 (vencidas en los dos).
set -euo pipefail
OUT="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cd "$W"
PW=vasak-test
GOOD_FROM=20260101000000Z
GOOD_TO=20460101000000Z
FRESH_FROM=20260102000000Z
FRESH_TO=20460101000000Z
STALE_TO=20260601000000Z
SAN="subjectAltName=email:confiable@vasak.test"
DP_URI="http://crl.vasak.test/crl-ca.crl"
LEAF_BASE="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\n$SAN"

key() { openssl genrsa -out "$1.key" 2048 2>/dev/null; }
ca() { # <nombre> <CN> <ext>
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -subj "/CN=$2" -sha256 \
    -not_before "$GOOD_FROM" -not_after "$GOOD_TO" \
    -addext "basicConstraints=$3" -addext "keyUsage=critical,keyCertSign,cRLSign"
}
# leaf <nombre> <CN> <emisor> <serial hex> <extensiones>
leaf() {
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
  printf '%b\n' "$5" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -set_serial "0x$4" \
    -not_before "$GOOD_FROM" -not_after "$GOOD_TO" -sha256 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
der() { openssl x509 -in "$1.pem" -outform DER -out "$OUT/$2.der"; }

# crl <salida> <ca> <seriales revocados separados por espacio|-> <desde> <hasta> <md> [ext...]
# `ext` son líneas extra de la sección [crl_ext] (la AKI del emisor va siempre).
crl() {
  local out="$1" ca="$2" serials="$3" from="$4" to="$5" md="$6"; shift 6
  local d="db-$out"; mkdir -p "$d"; : > "$d/index.txt"; echo 01 > "$d/crlnumber"
  if [ "$serials" != "-" ]; then
    for s in $serials; do
      printf 'R\t460101000000Z\t260301000000Z\t%s\tunknown\t/CN=x\n' "$s" >> "$d/index.txt"
    done
  fi
  { echo "[ca]"; echo "default_ca=c"
    echo "[c]"; echo "database=$d/index.txt"; echo "crlnumber=$d/crlnumber"
    echo "default_md=sha256"; echo "unique_subject=no"; echo "crl_extensions=crl_ext"
    echo "[crl_ext]"; echo "authorityKeyIdentifier=keyid:always"
    for e in "$@"; do echo "$e"; done
  } > "$d/cfg"
  openssl ca -gencrl -config "$d/cfg" -cert "$ca.pem" -keyfile "$ca.key" \
    -crl_lastupdate "$from" -crl_nextupdate "$to" -md "$md" -out "$out.pem"
  openssl crl -in "$out.pem" -outform DER -out "$OUT/$out.crl"
}

# ── La PKI ─────────────────────────────────────────────────────────────
key crlca; ca crlca "VasakOS Test CRL Root" "critical,CA:TRUE"
der crlca crl-ca
# Otra raíz con OTRO nombre, y una IMPOSTORA con el MISMO nombre y otra clave.
key crlotro; ca crlotro "VasakOS Test CRL Otro Emisor" "critical,CA:TRUE"
key crlimp;  ca crlimp  "VasakOS Test CRL Root" "critical,CA:TRUE"
key crlint; openssl req -new -key crlint.key -subj "/CN=VasakOS Test CRL Intermediate" -out crlint.csr
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n' > crlint.ext
openssl x509 -req -in crlint.csr -CA crlca.pem -CAkey crlca.key -set_serial 0x4004 \
  -not_before "$GOOD_FROM" -not_after "$GOOD_TO" -sha256 -extfile crlint.ext -out crlint.pem 2>/dev/null
der crlint crl-intermedio

key la; leaf la "Hoja A (con CRL-DP)" crlca A1B2C3D4E5F60718 "$LEAF_BASE\ncrlDistributionPoints=URI:$DP_URI"
openssl pkcs12 -export -inkey la.key -in la.pem -passout "pass:$PW" -out "$OUT/hoja-crl-dp.p12"
key lb; leaf lb "Hoja B (sin CRL-DP)" crlca 2002 "$LEAF_BASE"
openssl pkcs12 -export -inkey lb.key -in lb.pem -passout "pass:$PW" -out "$OUT/hoja-crl-sin-dp.p12"
key lc; leaf lc "Hoja C (bajo el intermedio)" crlint 3003 "$LEAF_BASE"
openssl pkcs12 -export -inkey lc.key -in lc.pem -certfile crlint.pem -passout "pass:$PW" -out "$OUT/hoja-crl-cadena.p12"
# La raíz CON su clave, para que las pruebas de Rust firmen CRLs a medida (p. ej. una enorme).
openssl pkcs12 -export -inkey crlca.key -in crlca.pem -passout "pass:$PW" -out "$OUT/crl-ca-con-clave.p12"

A=A1B2C3D4E5F60718; B=2002; C=3003; OTRO=7777

# ── Revocan (firmadas por el emisor directo) ───────────────────────────
crl crl-revoca-fresca  crlca "$A $B" $FRESH_FROM $FRESH_TO sha256
crl crl-revoca-vencida crlca "$A $B" $FRESH_FROM $STALE_TO sha256
crl crl-revoca-sha384  crlca "$A $B" $FRESH_FROM $FRESH_TO sha384
# Revocan pero la partición/alcance no es de entidades finales: el emisor igual la firmó.
crl crl-revoca-solo-ca crlca "$A" $FRESH_FROM $FRESH_TO sha256 "2.5.29.28=critical,DER:30038201ff"
# Intermedio: la hoja C se revoca por el intermedio (directo), no por la raíz.
crl crl-int-revoca     crlint "$C" $FRESH_FROM $FRESH_TO sha256
crl crl-raiz-revoca-c  crlca  "$C" $FRESH_FROM $FRESH_TO sha256

# ── Ausencia (no listan a A ni a B; sí a otro serial) ─────────────────
crl crl-limpia-fresca   crlca "$OTRO" $FRESH_FROM $FRESH_TO sha256
crl crl-limpia-vencida  crlca "$OTRO" $FRESH_FROM $STALE_TO sha256
crl crl-limpia-futura   crlca "$OTRO" 20990101000000Z 21000101000000Z sha256
crl crl-limpia-vacia    crlca "-"     $FRESH_FROM $FRESH_TO sha256
# Alcance: onlyContainsCACerts / onlySomeReasons / distributionPoint (casa y no casa).
crl crl-limpia-solo-ca  crlca "$OTRO" $FRESH_FROM $FRESH_TO sha256 "2.5.29.28=critical,DER:30038201ff"
crl crl-limpia-motivos  crlca "$OTRO" $FRESH_FROM $FRESH_TO sha256 "2.5.29.28=critical,DER:300483020780"
uri_dp() { # IDP con distributionPoint fullName URI <texto>
  local t="$1" hex n
  hex=$(printf '%s' "$t" | od -An -tx1 | tr -d ' \n'); n=${#t}
  printf '2.5.29.28=critical,DER:30%02xa0%02xa0%02x86%02x%s' $((n+6)) $((n+4)) $((n+2)) "$n" "$hex"
}
crl crl-limpia-dp-casa    crlca "$OTRO" $FRESH_FROM $FRESH_TO sha256 "$(uri_dp "$DP_URI")"
crl crl-limpia-dp-no-casa crlca "$OTRO" $FRESH_FROM $FRESH_TO sha256 "$(uri_dp http://crl.vasak.test/otra-particion.crl)"
# Extensión crítica que no entendemos.
crl crl-limpia-ext-critica crlca "$OTRO" $FRESH_FROM $FRESH_TO sha256 "1.2.3.4.5.6=critical,ASN1:NULL"

# ── No las sostenemos: indirecta, delta, SHA-1 (listan a A y a B) ──────
crl crl-indirecta crlca "$A $B" $FRESH_FROM $FRESH_TO sha256 "2.5.29.28=critical,DER:30038401ff"
crl crl-delta     crlca "$A $B" $FRESH_FROM $FRESH_TO sha256 "2.5.29.27=critical,ASN1:INTEGER:1"
crl crl-sha1      crlca "$A $B" $FRESH_FROM $FRESH_TO sha1

# ── Firmadas por quien NO es el emisor (listan a A y a B) ──────────────
crl crl-otro-nombre crlotro "$A $B" $FRESH_FROM $FRESH_TO sha256
crl crl-impostora   crlimp  "$A $B" $FRESH_FROM $FRESH_TO sha256

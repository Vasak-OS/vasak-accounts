#!/usr/bin/env bash
# Regenera los fixtures de confianza X.509 de S/MIME (vasak-mail#100).
# Todo es descartable: claves y certs de juguete, sin valor fuera de las pruebas.
# Uso: ./generar.sh   (necesita openssl >= 3.4 por -not_before/-not_after)
# Deja en este directorio sólo lo público (ca*.der) y los .p12 (contraseña
# `vasak-test`, hoja primero y luego los intermedios que viajan en el mensaje).
set -euo pipefail
OUT="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cd "$W"
PW=vasak-test
GOOD_FROM=20260101000000Z
GOOD_TO=20460101000000Z
SAN="subjectAltName=email:confiable@vasak.test"

key() { openssl genrsa -out "$1.key" "${2:-2048}" 2>/dev/null; }
eckey() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }

# selfca <nombre> <CN> <basicConstraints> <keyUsage> [not_before] [not_after] [digest]
selfca() {
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -subj "/CN=$2" -sha256 \
    -not_before "${5:-$GOOD_FROM}" -not_after "${6:-$GOOD_TO}" \
    -addext "basicConstraints=$3" -addext "keyUsage=$4"
}

# issue <nombre> <CN> <emisor> <extensiones|-> [digest] [not_before] [not_after]
# (la clave <nombre>.key ya existe). Con `-` en extensiones sale un cert v1 sin ext.
issue() {
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
  local ext=()
  if [ "$4" != "-" ]; then printf '%b\n' "$4" > "$1.ext"; ext=(-extfile "$1.ext"); fi
  openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -CAcreateserial \
    -not_before "${6:-$GOOD_FROM}" -not_after "${7:-$GOOD_TO}" "-${5:-sha256}" \
    "${ext[@]}" -out "$1.pem" 2>/dev/null
}

CA_EXT='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign'
CA0_EXT='basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign'
LEAF_EXT="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\n$SAN"

# p12 <nombre> [pems de la cadena que viajan...]
p12() {
  local name="$1"; shift
  : > "$name.chain"
  for c in "$@"; do cat "$c.pem" >> "$name.chain"; done
  if [ -s "$name.chain" ]; then
    openssl pkcs12 -export -inkey "$name.key" -in "$name.pem" -certfile "$name.chain" \
      -passout "pass:$PW" -out "$OUT/$name.p12"
  else
    openssl pkcs12 -export -inkey "$name.key" -in "$name.pem" -passout "pass:$PW" -out "$OUT/$name.p12"
  fi
}
der() { openssl x509 -in "$1.pem" -outform DER -out "$OUT/$2.der"; }

# leafsan <nombre> <CN> <emisor> <sanspec>: hoja de correo (emailProtection +
# digitalSignature) con un subjectAltName a medida (p. ej. "email:x@a.test" o "DNS:a.test").
leafsan() {
  issue "$1" "$2" "$3" \
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\nsubjectAltName=$4"
}

# ncroot <nombre> <CN> <salida.der> <nameConstraints>: una raíz CA con una extensión
# nameConstraints a medida (selfca no admite una ext extra), y su .der público.
ncroot() {
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -subj "/CN=$2" -sha256 \
    -not_before "$GOOD_FROM" -not_after "$GOOD_TO" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -addext "nameConstraints=$4"
  der "$1" "$3"
}

# ── La PKI buena: raíz → intermedio (pathlen 0) → hoja ─────────────────
key ca;  selfca ca "VasakOS Test SMIME Root" "critical,CA:TRUE" "critical,keyCertSign,cRLSign"
der ca ca
key int; issue int "VasakOS Test SMIME Intermediate" ca "$CA0_EXT"
der int ca-intermedio
key hoja; issue hoja "Prueba Confiable" int "$LEAF_EXT"
p12 hoja int; mv "$OUT/hoja.p12" "$OUT/hoja-cadena.p12"
# La hoja directa bajo la raíz, sin intermedio.
key directa; issue directa "Prueba Directa" ca "$LEAF_EXT"
p12 directa; mv "$OUT/directa.p12" "$OUT/hoja-directa.p12"

# ── Negativos de la hoja (todos bajo el intermedio bueno) ──────────────
key vencida; issue vencida "Vencida" int "$LEAF_EXT" sha256 20200101000000Z 20210101000000Z
p12 vencida int; mv "$OUT/vencida.p12" "$OUT/hoja-vencida.p12"
key futura; issue futura "Futura" int "$LEAF_EXT" sha256 20990101000000Z 21000101000000Z
p12 futura int; mv "$OUT/futura.p12" "$OUT/hoja-futura.p12"
key eku; issue eku "EKU de servidor" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n$SAN"
p12 eku int; mv "$OUT/eku.p12" "$OUT/hoja-eku-servidor.p12"
key sineku; issue sineku "Sin EKU" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n$SAN"
p12 sineku int; mv "$OUT/sineku.p12" "$OUT/hoja-sin-eku.p12"
key anyeku; issue anyeku "EKU cualquiera" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=anyExtendedKeyUsage\n$SAN"
p12 anyeku int; mv "$OUT/anyeku.p12" "$OUT/hoja-eku-cualquiera.p12"
key ku; issue ku "Sin firmar" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\nextendedKeyUsage=emailProtection\n$SAN"
p12 ku int; mv "$OUT/ku.p12" "$OUT/hoja-ku-sin-firma.p12"
key nonrep; issue nonrep "No repudio" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,nonRepudiation\nextendedKeyUsage=emailProtection\n$SAN"
p12 nonrep int; mv "$OUT/nonrep.p12" "$OUT/hoja-ku-no-repudio.p12"
key sinsan; issue sinsan "Sin SAN" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection"
# F-06: el correo sólo en el emailAddress del subject, sin SAN.
openssl req -new -key sinsan.key -subj "/CN=Sin SAN/emailAddress=confiable@vasak.test" -out sinsan.csr
openssl x509 -req -in sinsan.csr -CA int.pem -CAkey int.key -CAcreateserial \
  -not_before $GOOD_FROM -not_after $GOOD_TO -sha256 -extfile sinsan.ext -out sinsan.pem 2>/dev/null
p12 sinsan int; mv "$OUT/sinsan.p12" "$OUT/hoja-sin-san.p12"
key dns; issue dns "SAN sólo DNS" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\nsubjectAltName=DNS:confiable.vasak.test"
p12 dns int; mv "$OUT/dns.p12" "$OUT/hoja-san-dns.p12"
key multi; issue multi "SAN múltiple" int "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\nsubjectAltName=DNS:x.vasak.test,email:primero@vasak.test,email:Segundo@Vasak.Test"
p12 multi int; mv "$OUT/multi.p12" "$OUT/hoja-san-multiple.p12"
# Sin SAN, EKU ni keyUsage (sólo los identificadores de clave que openssl 4 agrega solo).
key v1; issue v1 "Solo identificadores" int -
p12 v1 int; mv "$OUT/v1.p12" "$OUT/hoja-solo-identificadores.p12"
key crit; issue crit "Crítica desconocida" int "$LEAF_EXT\n1.2.3.4.5.6=critical,ASN1:NULL"
p12 crit int; mv "$OUT/crit.p12" "$OUT/hoja-extension-critica.p12"
key debil 1024; issue debil "RSA 1024" int "$LEAF_EXT"
p12 debil int; mv "$OUT/debil.p12" "$OUT/hoja-rsa-1024.p12"
key sha1; issue sha1 "Firma SHA-1" int "$LEAF_EXT" sha1
p12 sha1 int; mv "$OUT/sha1.p12" "$OUT/hoja-firma-sha1.p12"
key s384; issue s384 "Firma SHA-384" int "$LEAF_EXT" sha384
p12 s384 int; mv "$OUT/s384.p12" "$OUT/hoja-firma-sha384.p12"
key s512; issue s512 "Firma SHA-512" int "$LEAF_EXT" sha512
p12 s512 int; mv "$OUT/s512.p12" "$OUT/hoja-firma-sha512.p12"

# ── Negativos de la CA ─────────────────────────────────────────────────
# Intermedio firmado con SHA-1 por la raíz.
key int1; issue int1 "Intermedio SHA-1" ca "$CA0_EXT" sha1
key h1; issue h1 "Bajo intermedio SHA-1" int1 "$LEAF_EXT"
p12 h1 int1; mv "$OUT/h1.p12" "$OUT/hoja-intermedio-sha1.p12"
# Intermedio sin cA (una hoja que firma a otra).
key intn; issue intn "Intermedio no CA" ca "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign"
key hn; issue hn "Bajo no CA" intn "$LEAF_EXT"
p12 hn intn; mv "$OUT/hn.p12" "$OUT/hoja-intermedio-no-ca.p12"
# Intermedio sin basicConstraints.
key intb; issue intb "Intermedio sin BC" ca "keyUsage=critical,keyCertSign"
key hb; issue hb "Bajo sin BC" intb "$LEAF_EXT"
p12 hb intb; mv "$OUT/hb.p12" "$OUT/hoja-intermedio-sin-bc.p12"
# Intermedio sin keyCertSign.
key intk; issue intk "Intermedio sin keyCertSign" ca "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature"
key hk; issue hk "Bajo sin keyCertSign" intk "$LEAF_EXT"
p12 hk intk; mv "$OUT/hk.p12" "$OUT/hoja-intermedio-sin-keycertsign.p12"
# Intermedio con EKU de servidor (encadenado de EKU) y con EKU de correo (ok).
key inte; issue inte "Intermedio EKU servidor" ca "$CA0_EXT\nextendedKeyUsage=serverAuth"
key he; issue he "Bajo EKU servidor" inte "$LEAF_EXT"
p12 he inte; mv "$OUT/he.p12" "$OUT/hoja-intermedio-eku-servidor.p12"
key intm; issue intm "Intermedio EKU correo" ca "$CA0_EXT\nextendedKeyUsage=emailProtection"
key hm; issue hm "Bajo EKU correo" intm "$LEAF_EXT"
p12 hm intm; mv "$OUT/hm.p12" "$OUT/hoja-intermedio-eku-correo.p12"
# Intermedio vencido.
key intv; issue intv "Intermedio vencido" ca "$CA0_EXT" sha256 20200101000000Z 20210101000000Z
key hv; issue hv "Bajo vencido" intv "$LEAF_EXT"
p12 hv intv; mv "$OUT/hv.p12" "$OUT/hoja-intermedio-vencido.p12"
# Intermedio con nameConstraints crítica (no se entiende → falla cerrado).
key intc; issue intc "Intermedio nameConstraints" ca "$CA_EXT\nnameConstraints=critical,permitted;email:.vasak.test"
key hc; issue hc "Bajo nameConstraints" intc "$LEAF_EXT"
p12 hc intc; mv "$OUT/hc.p12" "$OUT/hoja-intermedio-name-constraints.p12"
# pathLen: raíz → A (pathlen 0) → B (CA) → hoja.
key pa; issue pa "Intermedio A (pathlen 0)" ca "$CA0_EXT"
key pb; issue pb "Intermedio B" pa "$CA_EXT"
key hp; issue hp "Bajo A y B" pb "$LEAF_EXT"
p12 hp pb pa; mv "$OUT/hp.p12" "$OUT/hoja-pathlen-excedido.p12"
# Cadena de 12 intermedios (pasa el tope de profundidad).
prev=ca
for i in $(seq 1 12); do key d$i; issue d$i "Profundo $i" $prev "$CA_EXT"; prev=d$i; done
key hd; issue hd "Muy profunda" d12 "$LEAF_EXT"
deep=(); for i in $(seq 1 12); do deep+=(d$i); done
der d5 ca-profundo-5
p12 hd "${deep[@]}"; mv "$OUT/hd.p12" "$OUT/hoja-cadena-profunda.p12"

# ── #195: un intermedio self-issued no consume el pathLen (RFC 5280 §4.2.1.9) ──
RROOT="VasakOS Test Rollover Root"
key rsi; selfca rsi "$RROOT" "critical,CA:TRUE,pathlen:0" "critical,keyCertSign"
der rsi ca-rollover-root
# Cert de transición self-issued: subject == issuer == RROOT, clave propia, firmado por la raíz.
key tsi; issue tsi "$RROOT" rsi "$CA0_EXT"
key hsi; issue hsi "Bajo transicion self-issued" tsi "$LEAF_EXT"
p12 hsi tsi; mv "$OUT/hsi.p12" "$OUT/hoja-self-issued-intermedio.p12"
# Control: bajo la MISMA raíz pathlen:0, un intermedio NO self-issued (otro DN) sí gasta cupo.
key tni; issue tni "Intermedio normal rollover" rsi "$CA0_EXT"
key hni; issue hni "Bajo intermedio normal" tni "$LEAF_EXT"
p12 hni tni; mv "$OUT/hni.p12" "$OUT/hoja-rollover-intermedio-normal.p12"

# ── Anclas distintas ───────────────────────────────────────────────────
# Raíz vencida con una hoja directa vigente.
key cav; selfca cav "VasakOS Test Root vencida" "critical,CA:TRUE" "critical,keyCertSign" 20200101000000Z 20210101000000Z
der cav ca-vencida
key hav; issue hav "Bajo raíz vencida" cav "$LEAF_EXT"
p12 hav; mv "$OUT/hav.p12" "$OUT/hoja-raiz-vencida.p12"
# Ancla que no es CA (CA:FALSE) y una hoja bajo ella.
key can; selfca can "VasakOS Test no CA" "critical,CA:FALSE" "critical,keyCertSign"
der can ca-no-ca
key han; issue han "Bajo ancla no CA" can "$LEAF_EXT"
p12 han; mv "$OUT/han.p12" "$OUT/hoja-ancla-no-ca.p12"
# Ancla con nameConstraints crítica.
key cac; selfca cac "VasakOS Test Root nameConstraints" "critical,CA:TRUE" "critical,keyCertSign"
# (selfca no admite una ext extra: se rearma con la ext crítica)
openssl req -x509 -new -key cac.key -out cac.pem -subj "/CN=VasakOS Test Root nameConstraints" -sha256 \
  -not_before $GOOD_FROM -not_after $GOOD_TO \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -addext "nameConstraints=critical,permitted;email:.vasak.test"
der cac ca-name-constraints
key hac; issue hac "Bajo raíz nameConstraints" cac "$LEAF_EXT"
p12 hac; mv "$OUT/hac.p12" "$OUT/hoja-raiz-name-constraints.p12"
# La raíz con un tamaño débil: RSA 1024.
key caw 1024; selfca caw "VasakOS Test Root RSA 1024" "critical,CA:TRUE" "critical,keyCertSign"
der caw ca-rsa-1024
key haw; issue haw "Bajo raíz débil" caw "$LEAF_EXT"
p12 haw; mv "$OUT/haw.p12" "$OUT/hoja-raiz-rsa-1024.p12"

# ── #196: misma raíz buena (clave y DN) pero vencida, para el backtracking de anclas ──
openssl req -x509 -new -key ca.key -out caexp.pem -subj "/CN=VasakOS Test SMIME Root" -sha256 \
  -not_before 20200101000000Z -not_after 20210101000000Z \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
der caexp ca-raiz-vencida-mismo-nombre

# ── El atacante: usurpa el nombre de la raíz con otra clave ────────────
# Misma CN que la raíz buena, otra clave: el nombre casa, la firma no.
key fake; selfca fake "VasakOS Test SMIME Root" "critical,CA:TRUE" "critical,keyCertSign"
key hf; issue hf "Usurpa el emisor" fake "$LEAF_EXT"
p12 hf; mv "$OUT/hf.p12" "$OUT/hoja-emisor-usurpado.p12"
# Cadena propia viajando en el mensaje: CA del atacante embebida, no es ancla.
key atk; selfca atk "CA del atacante" "critical,CA:TRUE" "critical,keyCertSign"
key ha; issue ha "Bajo la CA del atacante" atk "$LEAF_EXT"
p12 ha atk; mv "$OUT/ha.p12" "$OUT/hoja-ca-del-atacante.p12"
der atk ca-atacante

# ── ECDSA P-256: raíz y hoja ───────────────────────────────────────────
eckey cae
openssl req -x509 -new -key cae.key -out cae.pem -subj "/CN=VasakOS Test EC Root" -sha256 \
  -not_before $GOOD_FROM -not_after $GOOD_TO \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
der cae ca-ec
eckey hae; issue hae "Hoja EC" cae "$LEAF_EXT"
p12 hae; mv "$OUT/hae.p12" "$OUT/hoja-ec.p12"
# Hoja EC bajo la raíz RSA (la firma del emisor es RSA, la clave de la hoja EC).
eckey hr; issue hr "Hoja EC bajo raíz RSA" ca "$LEAF_EXT"
p12 hr; mv "$OUT/hr.p12" "$OUT/hoja-ec-bajo-raiz-rsa.p12"
# Hoja RSA bajo la raíz EC (la firma del emisor es ECDSA).
key hq; issue hq "Hoja RSA bajo raíz EC" cae "$LEAF_EXT"
p12 hq; mv "$OUT/hq.p12" "$OUT/hoja-rsa-bajo-raiz-ec.p12"

# ── El atacante de la issue: autofirmado, SAN del jefe de la víctima ───
# Cumple TODO salvo el anclaje: EKU de correo, keyUsage, SAN y cA (lo que sale de un
# `openssl req -x509` con las extensiones de correo). Sólo le falta una ancla.
key yo
openssl req -x509 -new -key yo.key -out yo.pem -subj "/CN=CEO falso" -sha256 \
  -not_before $GOOD_FROM -not_after $GOOD_TO \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature,keyCertSign" \
  -addext "extendedKeyUsage=emailProtection" \
  -addext "subjectAltName=email:ceo@victima.test"
p12 yo; mv "$OUT/yo.p12" "$OUT/hoja-autofirmada-atacante.p12"
der yo ca-atacante-autofirmada

# ── #196: dos intermedios con el mismo subject y clave (vencido + renovado) ──
IDN="VasakOS Test Rollover Intermediate"
key intrb
issue intrb "$IDN" ca "$CA0_EXT"; der intrb int-rollover-good
issue intrb "$IDN" ca "$CA0_EXT" sha256 20200101000000Z 20210101000000Z; der intrb int-rollover-exp
key hrb; issue hrb "Bajo rollover de intermedio" intrb "$LEAF_EXT"
p12 hrb; mv "$OUT/hrb.p12" "$OUT/hoja-rollover-intermedio.p12"   # sólo la hoja

# ── #196 (backtracking tras recursión): un intermedio aceptable que muere ──
# Mismo subject y MISMA clave que `int` (ca-intermedio), pero emitido por una raíz NO
# anclada: es CA aceptable y firma la hoja, pero su cadena no llega a un ancla.
cp int.key intdead.key
key uanchor; selfca uanchor "VasakOS Test Unanchored Root" "critical,CA:TRUE" "critical,keyCertSign"
issue intdead "VasakOS Test SMIME Intermediate" uanchor "$CA0_EXT"
der intdead int-rollover-unanchored

# ── #196 (cota de DoS): bag hostil de certs self-signed con el mismo subject y clave ──
# 8 certs DISTINTOS (otro número de serie) que se firman válidamente entre sí: el motor
# ramifica en cada nivel (8! caminos sin el presupuesto), y como el subject no está anclado
# nunca cierra.
key hostile
for i in $(seq 1 8); do
  openssl req -x509 -new -key hostile.key -set_serial "$i" -subj "/CN=Hostile Root" -sha256 \
    -not_before $GOOD_FROM -not_after $GOOD_TO \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -out "hostile$i.pem"
  der "hostile$i" "hostil-$i"
done
cp hostile8.pem hostile.pem
key hh; issue hh "Bajo bag hostil" hostile "$LEAF_EXT"
p12 hh; mv "$OUT/hh.p12" "$OUT/hoja-bag-hostil.p12"

# ── #194: Name Constraints (RFC 5280 §4.2.1.10) ────────────────────────
# Las dos formas que el motor procesa (rfc822Name, dNSName) con casos que ANTES caían
# cerrado por «crítica no entendida» y ahora deben aceptarse si están dentro del espacio
# permitido, más los que deben rechazarse (fuera de permitido / dentro de excluido), y una
# forma no soportada (iPAddress) que sigue fallando cerrado.

# rfc822 permitido, forma host: raíz acotada a `vasak.test`. La hoja confiable@vasak.test
# cae dentro → acepta (antes caía cerrado). Otra hoja eve@otro.test cae fuera → rechaza.
key ncph; ncroot ncph "VasakOS Test Root NC email host" ca-nc-permit-email-host \
  "critical,permitted;email:vasak.test"
key hnph; issue hnph "Bajo NC email host" ncph "$LEAF_EXT"
p12 hnph; mv "$OUT/hnph.p12" "$OUT/hoja-nc-permit-email-host.p12"
key hnphf; leafsan hnphf "Fuera de NC email host" ncph "email:eve@otro.test"
p12 hnphf; mv "$OUT/hnphf.p12" "$OUT/hoja-nc-fuera-de-permitido.p12"

# Una raíz buena propia para los casos con INTERMEDIO acotado (así son autocontenidos:
# anclan en su propia raíz, no en la PKI compartida).
key ncbase; selfca ncbase "VasakOS Test Root NC base" "critical,CA:TRUE" "critical,keyCertSign"
der ncbase ca-nc-base

# rfc822 permitido, forma subdominio (.vasak.test) en un INTERMEDIO bajo la raíz NC base.
# user@mail.vasak.test es subdominio estricto → dentro → acepta.
key ncps; issue ncps "VasakOS Test NC email subdominio" ncbase \
  "$CA_EXT\nnameConstraints=critical,permitted;email:.vasak.test"
key hncps; leafsan hncps "Bajo NC email subdominio" ncps "email:user@mail.vasak.test"
p12 hncps ncps; mv "$OUT/hncps.p12" "$OUT/hoja-nc-permit-email-subdominio.p12"

# rfc822 excluido (forma host) en un intermedio: confiable@vasak.test cae DENTRO del
# excluido → rechaza; permitido@otra.test cae fuera del excluido → acepta (control).
key ncx; issue ncx "VasakOS Test NC email excluido" ncbase \
  "$CA_EXT\nnameConstraints=critical,excluded;email:vasak.test"
key hncx; issue hncx "Bajo NC excluido dentro" ncx "$LEAF_EXT"
p12 hncx ncx; mv "$OUT/hncx.p12" "$OUT/hoja-nc-excluido-dentro.p12"
key hncxo; leafsan hncxo "Bajo NC excluido fuera" ncx "email:permitido@otra.test"
p12 hncxo ncx; mv "$OUT/hncxo.p12" "$OUT/hoja-nc-excluido-fuera.p12"

# dNSName permitido: raíz acotada a `vasak.test`. Hoja con SAN DNS:host.vasak.test (sin
# correo: el binding del From no entra acá) cae dentro → acepta; DNS:host.otro.test → fuera.
key ncpd; ncroot ncpd "VasakOS Test Root NC dns" ca-nc-permit-dns \
  "critical,permitted;DNS:vasak.test"
key hncpd; leafsan hncpd "Bajo NC dns dentro" ncpd "DNS:host.vasak.test"
p12 hncpd; mv "$OUT/hncpd.p12" "$OUT/hoja-nc-dns-dentro.p12"
key hncpdf; leafsan hncpdf "Bajo NC dns fuera" ncpd "DNS:host.otro.test"
p12 hncpdf; mv "$OUT/hncpdf.p12" "$OUT/hoja-nc-dns-fuera.p12"

# Forma NO soportada (iPAddress): el motor no la sabe casar → falla cerrado, nunca acepta.
key ncip; ncroot ncip "VasakOS Test Root NC ip" ca-nc-ip \
  "critical,permitted;IP:10.0.0.0/255.0.0.0"
key hncip; issue hncip "Bajo NC ip" ncip "$LEAF_EXT"
p12 hncip; mv "$OUT/hncip.p12" "$OUT/hoja-nc-ip-no-soportada.p12"

# ── Endurecimiento del matcher de Name Constraints (revisión del PR #202) ──
# Cada fixture ancla en una raíz propia, generada en este mismo corrido.

# dNSName con punto inicial como EXCLUIDO: `.vasak.test` excluye host.vasak.test (antes el
# sufijo con doble punto no casaba y la hoja se confiaba).
key ncdx; ncroot ncdx "VasakOS Test Root NC dns excluido punto" ca-nc-dns-excluido-punto \
  "critical,excluded;DNS:.vasak.test"
key hncdx; leafsan hncdx "Bajo NC dns excluido punto" ncdx "DNS:host.vasak.test"
p12 hncdx; mv "$OUT/hncdx.p12" "$OUT/hoja-nc-dns-excluido-punto.p12"

# dNSName con punto inicial como PERMITIDO: subdominio estricto dentro, apex fuera.
key ncdp; ncroot ncdp "VasakOS Test Root NC dns permitido punto" ca-nc-dns-permitido-punto \
  "critical,permitted;DNS:.vasak.test"
key hncdp; leafsan hncdp "Bajo NC dns permitido punto dentro" ncdp "DNS:host.vasak.test"
p12 hncdp; mv "$OUT/hncdp.p12" "$OUT/hoja-nc-dns-permitido-punto-dentro.p12"
key hncda; leafsan hncda "Bajo NC dns permitido punto apex" ncdp "DNS:vasak.test"
p12 hncda; mv "$OUT/hncda.p12" "$OUT/hoja-nc-dns-permitido-punto-apex.p12"

# rfc822 mailbox exacto con mayúscula en la parte local: la parte local se compara EXACTA.
key ncmb; ncroot ncmb "VasakOS Test Root NC mailbox" ca-nc-mailbox \
  "critical,permitted;email:Admin@vasak.test"
key hncmbo; leafsan hncmbo "Bajo NC mailbox otro case" ncmb "email:admin@vasak.test"
p12 hncmbo; mv "$OUT/hncmbo.p12" "$OUT/hoja-nc-mailbox-otro-case.p12"
key hncme; leafsan hncme "Bajo NC mailbox mismo case" ncmb "email:Admin@vasak.test"
p12 hncme; mv "$OUT/hncme.p12" "$OUT/hoja-nc-mailbox-mismo-case.p12"

# Correos que el motor no sabe interpretar, bajo un excluido rfc822: fallan cerrado.
key ncmx; ncroot ncmx "VasakOS Test Root NC mailbox excluido" ca-nc-mailbox-excluido \
  "critical,excluded;email:vasak.test"
# El texto del SAN no puede llevar comillas ni espacio final por la config de openssl (las
# recorta), así que el rfc822Name se arma en DER crudo: `30 <len> 81 <len> <texto>`.
san_rfc822_raw() {
  local text="$1" hex
  hex=$(printf '%s' "$text" | od -An -tx1 | tr -d ' \n')
  printf '2.5.29.17=DER:30%02x81%02x%s' $(( ${#text} + 2 )) ${#text} "$hex"
}
RAW_LEAF="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection"
key hncq; issue hncq "Correo con parte local entre comillas" ncmx "$RAW_LEAF\n$(san_rfc822_raw '"a@b"@vasak.test')"
p12 hncq; mv "$OUT/hncq.p12" "$OUT/hoja-nc-correo-comillas.p12"
key hncs; issue hncs "Correo con espacio final" ncmx "$RAW_LEAF\n$(san_rfc822_raw 'confiable@vasak.test ')"
p12 hncs; mv "$OUT/hncs.p12" "$OUT/hoja-nc-correo-espacio-final.p12"

# nameConstraints en una hoja NO CA (RFC 5280 §4.2.1.10 lo prohíbe fuera de una CA).
key ncl; selfca ncl "VasakOS Test Root NC hoja" "critical,CA:TRUE" "critical,keyCertSign"
der ncl ca-nc-hoja
key hncl; issue hncl "Hoja con nameConstraints" ncl \
  "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\n$SAN\nnameConstraints=critical,permitted;email:vasak.test"
p12 hncl; mv "$OUT/hncl.p12" "$OUT/hoja-nc-en-hoja-no-ca.p12"

# Intermedio SELF-ISSUED (subject == issuer == el de la raíz) con un SAN viejo fuera del
# subtree permitido de la raíz, que emite una hoja DENTRO del subtree: la cadena es legítima.
RSIN="VasakOS Test Root NC self-issued"
key ncsi; ncroot ncsi "$RSIN" ca-nc-self-issued "critical,permitted;DNS:in.vasak.test"
key ncsii; issue ncsii "$RSIN" ncsi "$CA_EXT\nsubjectAltName=DNS:old.otro.test"
key hncsi; leafsan hncsi "Bajo self-issued con SAN viejo" ncsii "DNS:host.in.vasak.test"
p12 hncsi ncsii; mv "$OUT/hncsi.p12" "$OUT/hoja-nc-self-issued-san-viejo.p12"

# Tope de nombres por cert (defensa DoS): 129 dNSName, todos dentro del permitido.
key ncmany; ncroot ncmany "VasakOS Test Root NC muchos nombres" ca-nc-muchos-nombres \
  "critical,permitted;DNS:vasak.test"
MANY_SAN=$(for i in $(seq 1 129); do printf 'DNS:h%s.vasak.test,' "$i"; done)
key hncmany; leafsan hncmany "Hoja con 129 nombres" ncmany "${MANY_SAN%,}"
p12 hncmany; mv "$OUT/hncmany.p12" "$OUT/hoja-nc-muchos-nombres.p12"

# Host con doble punto final (`vasak.test..`): estructuralmente inválido, falla cerrado bajo
# una restricción de su tipo (antes se quitaba un solo punto y el host `vasak.test.` evadía
# el excluido). Se arma en DER crudo con `san_names_raw tag:texto ...` (81=rfc822, 82=dNS).
san_names_raw() {
  local body="" item tag text hex
  for item in "$@"; do
    tag="${item%%:*}"; text="${item#*:}"
    hex=$(printf '%s' "$text" | od -An -tx1 | tr -d ' \n')
    body+=$(printf '%s%02x%s' "$tag" ${#text} "$hex")
  done
  printf '2.5.29.17=DER:30%02x%s' $(( ${#body} / 2 )) "$body"
}
key ncdd; ncroot ncdd "VasakOS Test Root NC doble punto" ca-nc-doble-punto \
  "critical,excluded;email:vasak.test"
key hncdd; issue hncdd "Correo con doble punto final" ncdd "$RAW_LEAF\n$(san_names_raw '81:confiable@vasak.test..')"
p12 hncdd; mv "$OUT/hncdd.p12" "$OUT/hoja-nc-correo-doble-punto.p12"

key ncdn; ncroot ncdn "VasakOS Test Root NC dns doble punto" ca-nc-dns-doble-punto \
  "critical,excluded;DNS:vasak.test"
key hncdn; issue hncdn "DNS con doble punto final" ncdn \
  "$RAW_LEAF\n$(san_names_raw '82:host.vasak.test..' '81:confiable@otro.test')"
p12 hncdn; mv "$OUT/hncdn.p12" "$OUT/hoja-nc-dns-doble-punto.p12"

# ── Residuos de Name Constraints (vasak-accounts#203) ──────────────────────────────────
# Base de subtree con UN punto final de FQDN canónico: tiene que casar igual que sin el punto
# (antes la raíz entera fallaba cerrado por sobre-rechazo). Una raíz por forma de base.
key ncp1; ncroot ncp1 "VasakOS Test Root NC permitido host punto final" ca-nc-permit-email-host-punto-final \
  "critical,permitted;email:vasak.test."
key hncp1; leafsan hncp1 "Bajo NC permitido host punto final" ncp1 "email:user@vasak.test"
p12 hncp1; mv "$OUT/hncp1.p12" "$OUT/hoja-nc-permit-email-host-punto-final.p12"

key ncp2; ncroot ncp2 "VasakOS Test Root NC permitido dominio punto final" ca-nc-permit-email-dominio-punto-final \
  "critical,permitted;email:.vasak.test."
key hncp2; leafsan hncp2 "Bajo NC permitido dominio punto final" ncp2 "email:user@host.vasak.test"
p12 hncp2; mv "$OUT/hncp2.p12" "$OUT/hoja-nc-permit-email-dominio-punto-final.p12"

key ncp3; ncroot ncp3 "VasakOS Test Root NC permitido mailbox punto final" ca-nc-permit-mailbox-punto-final \
  "critical,permitted;email:user@vasak.test."
key hncp3; leafsan hncp3 "Bajo NC permitido mailbox punto final" ncp3 "email:user@vasak.test"
p12 hncp3; mv "$OUT/hncp3.p12" "$OUT/hoja-nc-permit-mailbox-punto-final.p12"

key ncp4; ncroot ncp4 "VasakOS Test Root NC permitido dns punto final" ca-nc-permit-dns-punto-final \
  "critical,permitted;DNS:vasak.test."
key hncp4; leafsan hncp4 "Bajo NC permitido dns punto final" ncp4 "DNS:host.vasak.test"
p12 hncp4; mv "$OUT/hncp4.p12" "$OUT/hoja-nc-permit-dns-punto-final.p12"

key ncp5; ncroot ncp5 "VasakOS Test Root NC permitido dns dominio punto final" ca-nc-permit-dns-dominio-punto-final \
  "critical,permitted;DNS:.vasak.test."
key hncp5; leafsan hncp5 "Bajo NC permitido dns dominio punto final" ncp5 "DNS:host.vasak.test"
p12 hncp5; mv "$OUT/hncp5.p12" "$OUT/hoja-nc-permit-dns-dominio-punto-final.p12"

# Excluidos con punto final: la exclusión SIGUE mordiendo tras normalizar (anti fail-open).
# Cada raíz lleva una hoja que presenta el nombre excluido y otra ajena que tiene que cerrar,
# para probar que la exclusión es selectiva y no un rechazo en bloque.
key ncx1; ncroot ncx1 "VasakOS Test Root NC excluido host punto final" ca-nc-excl-email-host-punto-final \
  "critical,excluded;email:evil.test."
key hncx1; leafsan hncx1 "Bajo NC excluido host punto final (excluida)" ncx1 "email:user@evil.test"
p12 hncx1; mv "$OUT/hncx1.p12" "$OUT/hoja-nc-excl-email-host-punto-final-excluida.p12"
key hncx1o; leafsan hncx1o "Bajo NC excluido host punto final (ajena)" ncx1 "email:user@ok.test"
p12 hncx1o; mv "$OUT/hncx1o.p12" "$OUT/hoja-nc-excl-email-host-punto-final-ajena.p12"

key ncx2; ncroot ncx2 "VasakOS Test Root NC excluido dominio punto final" ca-nc-excl-email-dominio-punto-final \
  "critical,excluded;email:.evil.test."
key hncx2; leafsan hncx2 "Bajo NC excluido dominio punto final (excluida)" ncx2 "email:user@host.evil.test"
p12 hncx2; mv "$OUT/hncx2.p12" "$OUT/hoja-nc-excl-email-dominio-punto-final-excluida.p12"
key hncx2o; leafsan hncx2o "Bajo NC excluido dominio punto final (ajena)" ncx2 "email:user@host.ok.test"
p12 hncx2o; mv "$OUT/hncx2o.p12" "$OUT/hoja-nc-excl-email-dominio-punto-final-ajena.p12"

key ncx3; ncroot ncx3 "VasakOS Test Root NC excluido dns punto final" ca-nc-excl-dns-punto-final \
  "critical,excluded;DNS:evil.test."
key hncx3; leafsan hncx3 "Bajo NC excluido dns punto final (excluida)" ncx3 "DNS:host.evil.test"
p12 hncx3; mv "$OUT/hncx3.p12" "$OUT/hoja-nc-excl-dns-punto-final-excluida.p12"
key hncx3o; leafsan hncx3o "Bajo NC excluido dns punto final (ajena)" ncx3 "DNS:host.ok.test"
p12 hncx3o; mv "$OUT/hncx3o.p12" "$OUT/hoja-nc-excl-dns-punto-final-ajena.p12"

key ncx4; ncroot ncx4 "VasakOS Test Root NC excluido dns dominio punto final" ca-nc-excl-dns-dominio-punto-final \
  "critical,excluded;DNS:.evil.test."
key hncx4; leafsan hncx4 "Bajo NC excluido dns dominio punto final (excluida)" ncx4 "DNS:host.evil.test"
p12 hncx4; mv "$OUT/hncx4.p12" "$OUT/hoja-nc-excl-dns-dominio-punto-final-excluida.p12"
key hncx4o; leafsan hncx4o "Bajo NC excluido dns dominio punto final (ajena)" ncx4 "DNS:host.ok.test"
p12 hncx4o; mv "$OUT/hncx4o.p12" "$OUT/hoja-nc-excl-dns-dominio-punto-final-ajena.p12"

# directoryName: forma NO soportada a propósito (fail closed). Se arma con un -config porque
# `dirName:` referencia una sección. La hoja cerraría por su correo (permitido/no excluido):
# lo único que la hace fallar es la presencia del directoryName, y de cada raíz sale un control
# idéntico sin él que sí cierra.
ncroot_dn() { # <nombre> <CN> <salida.der> <nameConstraints con dirName:dn_sec>
  cat > "$1.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3
[dn]
CN = $2
[v3]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
nameConstraints = $4
[dn_sec]
C = XX
O = Excluida
CNF
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -config "$1.cnf" -sha256 \
    -not_before "$GOOD_FROM" -not_after "$GOOD_TO"
  der "$1" "$3"
}
key ncdx1; ncroot_dn ncdx1 "VasakOS Test Root NC excluido directoryName" ca-nc-excl-directoryname \
  "critical,excluded;email:evil.test,excluded;dirName:dn_sec"
key hncdx1; leafsan hncdx1 "Bajo NC excluido directoryName" ncdx1 "email:user@vasak.test"
p12 hncdx1; mv "$OUT/hncdx1.p12" "$OUT/hoja-nc-excl-directoryname.p12"
key ncdx1c; ncroot ncdx1c "VasakOS Test Root NC excluido sin directoryName" ca-nc-excl-sin-directoryname \
  "critical,excluded;email:evil.test"
key hncdx1c; leafsan hncdx1c "Bajo NC excluido sin directoryName" ncdx1c "email:user@vasak.test"
p12 hncdx1c; mv "$OUT/hncdx1c.p12" "$OUT/hoja-nc-excl-sin-directoryname.p12"

key ncdp1; ncroot_dn ncdp1 "VasakOS Test Root NC permitido directoryName" ca-nc-permit-directoryname \
  "critical,permitted;email:vasak.test,permitted;dirName:dn_sec"
key hncdp1; leafsan hncdp1 "Bajo NC permitido directoryName" ncdp1 "email:user@vasak.test"
p12 hncdp1; mv "$OUT/hncdp1.p12" "$OUT/hoja-nc-permit-directoryname.p12"
key ncdp1c; ncroot ncdp1c "VasakOS Test Root NC permitido sin directoryName" ca-nc-permit-sin-directoryname \
  "critical,permitted;email:vasak.test"
key hncdp1c; leafsan hncdp1c "Bajo NC permitido sin directoryName" ncdp1c "email:user@vasak.test"
p12 hncdp1c; mv "$OUT/hncdp1c.p12" "$OUT/hoja-nc-permit-sin-directoryname.p12"

# ── sign-then-encrypt: firmado por la hoja buena y cifrado a ../cert.pem ─
printf 'Content-Type: text/plain; charset=utf-8\r\n\r\nmensaje secreto firmado con cadena\r\n' > body.txt
openssl cms -sign -in body.txt -signer hoja.pem -inkey hoja.key -certfile hoja.chain \
  -nodetach -md sha256 -out firmado.msg
openssl cms -encrypt -aes256 -in firmado.msg -from confiable@vasak.test -to yo@vasak.test \
  -subject "cifrado+firmado con cadena" -out "$OUT/cifrado-firmado-cadena.eml" "$OUT/../cert.pem"
echo "listo: $(ls "$OUT" | grep -c -e '^hoja-' -e '^ca.*\.der') archivos"

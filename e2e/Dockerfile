FROM alpine:3.22
RUN apk add --no-cache python3 openvpn openssl dnsmasq
COPY . /test/
WORKDIR /test
CMD ["sh","server.sh"]

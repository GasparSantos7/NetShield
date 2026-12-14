#include <WiFi.h>
#include <WiFiUdp.h>
#include "secrets.h"

// ===== CONFIGURACAO DNS =====
IPAddress DNS_UPSTREAM(1, 1, 1, 1);
const uint16_t DNS_PORT = 53;

WiFiUDP dnsUDP;
WiFiUDP upstreamUDP;

byte dnsBuffer[1500];
byte responseBuffer[1500];

unsigned long totalQueries = 0;
unsigned long successfulQueries = 0;
unsigned long failedQueries = 0;

// ===== TIPOS DNS =====
const char* getDnsType(uint16_t type) {
  switch (type) {
    case 1:  return "A";
    case 2:  return "NS";
    case 5:  return "CNAME";
    case 6:  return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 255: return "ANY";
    default: return "OUTRO";
  }
}

// ===== PARSER DNS =====
bool parseDNSQuery(
  byte* packet,
  int length,
  char* domain,
  size_t domainSize,
  uint16_t* queryType
) {
  if (length < 17) return false;

  // Um pedido DNS normal deve ter pelo menos uma pergunta
  uint16_t questionCount =
    (packet[4] << 8) | packet[5];

  if (questionCount < 1) return false;

  int pos = 12;
  size_t domainLength = 0;

  while (pos < length) {
    byte labelLength = packet[pos++];

    if (labelLength == 0) break;

    // Não aceitar compressao neste campo
    if ((labelLength & 0xC0) != 0) return false;

    if (labelLength > 63 || pos + labelLength > length) {
      return false;
    }

    if (domainLength > 0) {
      if (domainLength + 1 >= domainSize) return false;
      domain[domainLength++] = '.';
    }

    if (domainLength + labelLength >= domainSize) {
      return false;
    }

    for (int i = 0; i < labelLength; i++) {
      domain[domainLength++] = (char)packet[pos++];
    }
  }

  if (pos + 4 > length || domainLength == 0) {
    return false;
  }

  domain[domainLength] = '\0';

  *queryType = (packet[pos] << 8) | packet[pos + 1];

  return true;
}

// ===== WIFI =====
void connectWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  Serial.print("A ligar ao Wi-Fi");

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("\nWi-Fi ligado!");
  Serial.print("IP ESP32: ");
  Serial.println(WiFi.localIP());

  Serial.print("Gateway: ");
  Serial.println(WiFi.gatewayIP());
}

// ===== SETUP =====
void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n=== NETSHIELD DNS v0.3 ===");

  connectWiFi();

  if (!dnsUDP.begin(DNS_PORT)) {
    Serial.println("Erro ao iniciar servidor DNS!");
    while (true) delay(1000);
  }

  upstreamUDP.begin(0);

  Serial.println("Servidor DNS iniciado!");
  Serial.println("Upstream DNS: 1.1.1.1");
  Serial.println("A aguardar pedidos...");
}

// ===== PROCESSAR DNS =====
void processDNS() {
  int packetSize = dnsUDP.parsePacket();

  if (packetSize <= 0) return;

  if (packetSize > sizeof(dnsBuffer)) {
    failedQueries++;
    return;
  }

  IPAddress clientIP = dnsUDP.remoteIP();
  uint16_t clientPort = dnsUDP.remotePort();

  int len = dnsUDP.read(dnsBuffer, sizeof(dnsBuffer));

  if (len < 12 || (dnsBuffer[2] & 0x80)) {
    failedQueries++;
    return;
  }

  totalQueries++;

  char domain[254];
  uint16_t queryType = 0;

  Serial.printf("\n=== PEDIDO DNS #%lu ===\n", totalQueries);
  Serial.print("Cliente: ");
  Serial.println(clientIP);

  bool validQuery = parseDNSQuery(
    dnsBuffer,
    len,
    domain,
    sizeof(domain),
    &queryType
  );

  if (validQuery) {
    Serial.print("Dominio: ");
    Serial.println(domain);

    Serial.print("Tipo: ");
    Serial.println(getDnsType(queryType));
  } else {
    Serial.println("Nao foi possivel interpretar o pedido DNS");
  }

  // Limpar respostas antigas
  while (upstreamUDP.parsePacket() > 0) {
    while (upstreamUDP.available()) {
      upstreamUDP.read();
    }
  }

  if (!upstreamUDP.beginPacket(DNS_UPSTREAM, DNS_PORT)) {
    failedQueries++;
    return;
  }

  upstreamUDP.write(dnsBuffer, len);

  if (!upstreamUDP.endPacket()) {
    failedQueries++;
    return;
  }

  unsigned long startTime = millis();
  int responseSize = 0;

  while (millis() - startTime < 1500) {
    int available = upstreamUDP.parsePacket();

    if (available <= 0) {
      delay(1);
      continue;
    }

    IPAddress responseIP = upstreamUDP.remoteIP();
    uint16_t responsePort = upstreamUDP.remotePort();

    if (available > sizeof(responseBuffer)) {
      while (upstreamUDP.available()) upstreamUDP.read();
      continue;
    }

    int received = upstreamUDP.read(
      responseBuffer,
      sizeof(responseBuffer)
    );

    if (responseIP != DNS_UPSTREAM ||
        responsePort != DNS_PORT ||
        received < 12) continue;

    if (responseBuffer[0] != dnsBuffer[0] ||
        responseBuffer[1] != dnsBuffer[1]) continue;

    if (!(responseBuffer[2] & 0x80)) continue;

    responseSize = received;
    break;
  }

  if (responseSize > 0) {
    if (dnsUDP.beginPacket(clientIP, clientPort)) {
      dnsUDP.write(responseBuffer, responseSize);

      if (dnsUDP.endPacket()) {
        successfulQueries++;
        Serial.println("Acao: PERMITIR");
        Serial.println("DNS: RESPOSTA VALIDADA E ENVIADA");
      } else {
        failedQueries++;
      }
    } else {
      failedQueries++;
    }
  } else {
    failedQueries++;
    Serial.println("DNS: TIMEOUT OU RESPOSTA INVALIDA");
  }

  Serial.printf(
    "Sucessos: %lu | Falhas: %lu\n",
    successfulQueries,
    failedQueries
  );
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Wi-Fi desligado!");
    delay(1000);
    return;
  }

  processDNS();
}

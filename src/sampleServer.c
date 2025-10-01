
#include "mongoose.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>

#if defined(_WIN32)
  #include <direct.h>
  #include <io.h>
  #include <sys/types.h>
  #include <sys/stat.h>
  #define MKDIR(p) _mkdir(p)
  #define strncasecmp _strnicmp
#else
  #include <sys/stat.h>
  #include <dirent.h>
  #define MKDIR(p) mkdir((p), 0755)
#endif


#define MIN(a, b) ((a) < (b) ? (a) : (b))


typedef unsigned int   u32;
typedef unsigned long long u64;
typedef struct { u64 len; u32 state[8]; unsigned char buf[64]; size_t r; } sha256_ctx;

static u32 R(u32 x, u32 n){ return (x>>n)|(x<<(32-n)); }
static u32 Ch(u32 x,u32 y,u32 z){ return (x&y)^(~x&z); }
static u32 Maj(u32 x,u32 y,u32 z){ return (x&y)^(x&z)^(y&z); }
static u32 S0(u32 x){ return R(x,2)^R(x,13)^R(x,22); }
static u32 S1(u32 x){ return R(x,6)^R(x,11)^R(x,25); }
static u32 s0(u32 x){ return R(x,7)^R(x,18)^(x>>3); }
static u32 s1(u32 x){ return R(x,17)^R(x,19)^(x>>10); }
static const u32 K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static void sha256_init(sha256_ctx *c){
  c->len=0; c->r=0;
  c->state[0]=0x6a09e667; c->state[1]=0xbb67ae85; c->state[2]=0x3c6ef372; c->state[3]=0xa54ff53a;
  c->state[4]=0x510e527f; c->state[5]=0x9b05688c; c->state[6]=0x1f83d9ab; c->state[7]=0x5be0cd19;
}
static void sha256_process(sha256_ctx *c, const unsigned char *data){
  u32 w[64],a,b,d,e,f,g,h,t1,t2;
  for(int i=0;i<16;i++){ w[i]=(data[i*4]<<24)|(data[i*4+1]<<16)|(data[i*4+2]<<8)|(data[i*4+3]); }
  for(int i=16;i<64;i++){ w[i]=s1(w[i-2])+w[i-7]+s0(w[i-15])+w[i-16]; }
  a=c->state[0]; b=c->state[1]; d=c->state[2]; e=c->state[3];
  f=c->state[4]; g=c->state[5]; h=c->state[6]; t1=c->state[7];
  for(int i=0;i<64;i++){
    u32 T1=t1+S1(f)+Ch(f,g,h)+K[i]+w[i];
    u32 T2=S0(a)+Maj(a,b,d);
    t1=h; h=g; g=f; f=e; e=d+T1; d=b; b=a; a=T1+T2;
  }
  c->state[0]+=a; c->state[1]+=b; c->state[2]+=d; c->state[3]+=e;
  c->state[4]+=f; c->state[5]+=g; c->state[6]+=h; c->state[7]+=t1;
}
static void sha256_update(sha256_ctx *c,const void *data,size_t len){
  const unsigned char *p=(const unsigned char*)data;
  c->len += (u64)len*8;
  while(len--){
    c->buf[c->r++]=*p++;
    if(c->r==64){ sha256_process(c,c->buf); c->r=0; }
  }
}
static void sha256_final(sha256_ctx *c,unsigned char out[32]){
  size_t i=c->r;
  c->buf[i++]=0x80;
  if(i>56){ while(i<64) c->buf[i++]=0; sha256_process(c,c->buf); i=0; }
  while(i<56) c->buf[i++]=0;
  for(int j=7;j>=0;j--) c->buf[i++]=(unsigned char)((c->len>>(j*8))&0xff);
  sha256_process(c,c->buf);
  for(int j=0;j<8;j++){
    out[j*4+0]=(unsigned char)(c->state[j]>>24);
    out[j*4+1]=(unsigned char)(c->state[j]>>16);
    out[j*4+2]=(unsigned char)(c->state[j]>>8);
    out[j*4+3]=(unsigned char)(c->state[j]);
  }
}
static void hmac_sha256(const unsigned char *key,size_t keylen,
                        const unsigned char *msg,size_t msglen,
                        unsigned char mac[32]){
  unsigned char k_ipad[64], k_opad[64], tk[32];
  if(keylen>64){
    sha256_ctx t; sha256_init(&t); sha256_update(&t,key,keylen); sha256_final(&t,tk);
    key=tk; keylen=32;
  }
  memset(k_ipad,0,64); memset(k_opad,0,64);
  memcpy(k_ipad,key,keylen); memcpy(k_opad,key,keylen);
  for(int i=0;i<64;i++){ k_ipad[i]^=0x36; k_opad[i]^=0x5c; }
  sha256_ctx c; unsigned char inner[32];
  sha256_init(&c); sha256_update(&c,k_ipad,64); sha256_update(&c,msg,msglen); sha256_final(&c,inner);
  sha256_init(&c); sha256_update(&c,k_opad,64); sha256_update(&c,inner,32); sha256_final(&c,mac);
}


static const char B64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static int b64url_enc(const unsigned char *in,size_t inlen,char *out,size_t outsz){
  size_t i=0,j=0; unsigned int v;
  while(i<inlen){
    if(j+4>=outsz) return 0;
    v=in[i++]<<16; if(i<=inlen) v|=(i<inlen?in[i]:0)<<8; if(i<inlen) i++;
    if(i<=inlen) v|=(i<inlen?in[i]:0); if(i<inlen) i++;
    out[j++]=B64[(v>>18)&63]; out[j++]=B64[(v>>12)&63];
    out[j++]= ( (i-1) > inlen ? '=' : B64[(v>>6)&63] );
    out[j++]= ( (i)    > inlen ? '=' : B64[(v)&63] );
  }
  
  while(j>0 && out[j-1]=='=') j--;
  out[j]=0; return (int)j;
}


static int b64url_dec(const char *in,unsigned char *out,size_t outsz){
  int T[256]; memset(T,-1,sizeof T);
  for(int i=0;i<64;i++) T[(unsigned char)B64[i]]=i;
  size_t len=strlen(in);
 
  size_t pad=(4 - (len%4))%4;
  char *tmp=(char*)malloc(len+pad+1);
  memcpy(tmp,in,len); for(size_t k=0;k<pad;k++) tmp[len+k]='='; tmp[len+pad]=0;
  const unsigned char *p=(const unsigned char*)tmp;
  size_t i=0,j=0; int a,b,c,d;
  while(p[i]){
    if(p[i]=='=') break;
    a=T[p[i++]]; b=T[p[i++]];
    if(a<0||b<0){ free(tmp); return -1; }
    if(j>=outsz){ free(tmp); return -1; }
    out[j++]=(a<<2)|((b&0x30)>>4);
    if(p[i]=='='){ break; }
    c=T[p[i++]]; if(c<0){ free(tmp); return -1; }
    if(j>=outsz){ free(tmp); return -1; }
    out[j++]=((b&0x0f)<<4)|((c&0x3c)>>2);
    if(p[i]=='='){ break; }
    d=T[p[i++]]; if(d<0){ free(tmp); return -1; }
    if(j>=outsz){ free(tmp); return -1; }
    out[j++]=((c&0x03)<<6)|d;
  }
  free(tmp); return (int)j;
}


static void rand_token(char *out, size_t n) {
  static const char alnum[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  size_t L = sizeof(alnum) - 1;
  if (n == 0) return;
  for (size_t i = 0; i < n - 1; ++i) out[i] = alnum[rand() % L];
  out[n - 1] = '\0';
}


static char   g_session_token[128] = "";
static time_t g_session_expiry     = 0;
static const int SESSION_TTL_SEC   = 240;

static void issue_session_token(void) {
  snprintf(g_session_token, sizeof g_session_token, "test_token_123"); 
  g_session_expiry = time(NULL) + SESSION_TTL_SEC;
}

static void trim_spaces(const char **p, size_t *len) {
  while (*len && (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n')) { (*p)++; (*len)--; }
}

static int parse_bearer_token(struct mg_http_message *hm, char *out, size_t outsz) {
  struct mg_str *h = mg_http_get_header(hm, "Authorization");
  if (!h || outsz == 0) return 0;
  const char *buf = h->buf; size_t len = (size_t) h->len;
  if (len < 7) return 0;
  if (strncasecmp(buf, "Bearer", 6) != 0) return 0;
  if (len >= 7 && (buf[6] == ' ' || buf[6] == '\t')) {
    const char *p = buf + 7; size_t n = len - 7; trim_spaces(&p, &n);
    if (n == 0) return 0; if (n >= outsz) n = outsz - 1; memcpy(out, p, n); out[n] = 0; return 1;
  }
  return 0;
}

static int validate_session(struct mg_http_message *hm) {
  char token[128] = {0};
  if (!parse_bearer_token(hm, token, sizeof token)) return 0;
  if (strcmp(token, g_session_token) != 0) return 0;
  if (time(NULL) > g_session_expiry) return 0;
  return 1;
}


static const char *JWT_HEADER_B64 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
static const char *JWT_SECRET     = "CHANGE_ME_DEV_SECRET_32BYTES_MIN";    


static void json_escape(const char *in, char *out, size_t outsz) {
  size_t j=0;
  for(size_t i=0; in[i] && j+2<outsz; i++){
    char c=in[i];
    if(c=='"' || c=='\\'){ out[j++]='\\'; out[j++]=c; }
    else if((unsigned char)c<0x20){ }
    else { out[j++]=c; }
  }
  out[j]=0;
}

static int parse_json_long(const char *json, const char *key, long *out) {

  char pat[64]; snprintf(pat, sizeof pat, "\"%s\":", key);
  const char *p = strstr(json, pat);
  if(!p) return 0;
  p += strlen(pat);
  while(*p==' '||*p=='\t') p++;
  char *end=NULL; long v = strtol(p,&end,10);
  if(end==p) return 0;
  *out = v; return 1;
}

static int parse_json_str(const char *json, const char *key, char *out, size_t outsz) {
  
  char pat[64]; snprintf(pat, sizeof pat, "\"%s\":\"", key);
  const char *p = strstr(json, pat);
  if(!p) return 0;
  p += strlen(pat);
  size_t j=0;
  while(*p && *p!='"' && j+1<outsz){
    if(*p=='\\' && *(p+1)) { p++; out[j++]=*p++; }
    else out[j++]=*p++;
  }
  out[j]=0;
  return 1;
}



typedef struct {
  long frequency;
  long something1;
  long something2;
  long something3;
  long something4;
  int mySelect;
  int checkboxStatus5;
} Settings;

static Settings g_settings = {
  .frequency = 80,
  .something1 = 225,
  .something2 = 300,
  .something3 = 560,
  .something4 = 650,
  .mySelect = 1,
  .checkboxStatus5 = 1
};


static void apply_setting_change(const char *key, const char *val_str) {
  if (strcmp(key, "frequency") == 0) {
    g_settings.frequency = strtol(val_str, NULL, 10);
    printf("Setting 'frequency' changed to: %ld\n", g_settings.frequency);
  } else if (strcmp(key, "something1") == 0) {
    g_settings.something1 = strtol(val_str, NULL, 10);
    printf("Setting 'something1' changed to: %ld\n", g_settings.something1);
  } else if (strcmp(key, "mySelect") == 0) {
    g_settings.mySelect = strtol(val_str, NULL, 10);
    printf("Setting 'mySelect' changed to: %d\n", g_settings.mySelect);
  } else if (strcmp(key, "checkboxStatus5") == 0) {
    g_settings.checkboxStatus5 = (strcmp(val_str, "true") == 0);
    printf("Setting 'checkboxStatus5' changed to: %s\n", val_str);
  }
}

static int jwt_create_confirm(const char *key, const char *value, char *out, size_t outsz) {
  char keye[256], vale[512]; keye[0]=vale[0]=0;
  json_escape(key?key:"", keye, sizeof keye);
  json_escape(value?value:"", vale, sizeof vale);

  time_t now = time(NULL);
  long iat = (long) now;
  long exp = (long) (now + 30); 

  
  char payload[1024];
  
  snprintf(payload, sizeof payload,
    "{\"key\":\"%s\",\"value\":\"%s\",\"iat\":%ld,\"exp\":%ld}",
    keye, vale, iat, exp);

  
  char payload_b64[1500]; payload_b64[0]=0;
  if (!b64url_enc((const unsigned char*)payload, strlen(payload), payload_b64, sizeof payload_b64)) return 0;

  
  char signing_input[2000];
  snprintf(signing_input, sizeof signing_input, "%s.%s", JWT_HEADER_B64, payload_b64);

  
  unsigned char mac[32];
  hmac_sha256((const unsigned char*)JWT_SECRET, strlen(JWT_SECRET),
              (const unsigned char*)signing_input, strlen(signing_input), mac);

  
  char sig_b64[100]; sig_b64[0]=0;
  if (!b64url_enc(mac, 32, sig_b64, sizeof sig_b64)) return 0;

  
  snprintf(out, outsz, "%s.%s", signing_input, sig_b64);
  return 1;
}

static int jwt_create_upload_confirm(const char *key, const char *filename, char *out, size_t outsz) {
  char keye[256], fnamee[512]; keye[0]=fnamee[0]=0;
  json_escape(key?key:"", keye, sizeof keye);
  json_escape(filename?filename:"", fnamee, sizeof fnamee);

  time_t now = time(NULL);
  long iat = (long) now;
  long exp = (long) (now + 30); 

  
  char payload[1024];
  snprintf(payload, sizeof payload,
    "{\"key\":\"%s\",\"filename\":\"%s\",\"iat\":%ld,\"exp\":%ld}",
    keye, fnamee, iat, exp);

  
  char payload_b64[1500]; payload_b64[0]=0;
  if (!b64url_enc((const unsigned char*)payload, strlen(payload), payload_b64, sizeof payload_b64)) return 0;


  char signing_input[2000];
  snprintf(signing_input, sizeof signing_input, "%s.%s", JWT_HEADER_B64, payload_b64);


  unsigned char mac[32];
  hmac_sha256((const unsigned char*)JWT_SECRET, strlen(JWT_SECRET),
              (const unsigned char*)signing_input, strlen(signing_input), mac);


  char sig_b64[100]; sig_b64[0]=0;
  if (!b64url_enc(mac, 32, sig_b64, sizeof sig_b64)) return 0;


  snprintf(out, outsz, "%s.%s", signing_input, sig_b64);
  return 1;
}

static int jwt_verify_and_extract(const char *jwt, char *key_out, size_t key_outsz,
                                  char *val_out, size_t val_outsz, char *filename_out, size_t filename_outsz) {
 
  const char *p1 = strchr(jwt, '.'); if(!p1) return 0;
  const char *p2 = strchr(p1+1, '.'); if(!p2) return 0;

  size_t hlen = (size_t)(p1 - jwt);
  size_t plen = (size_t)(p2 - (p1+1));
  const char *hb64 = jwt;
  char header_b64[256]; if(hlen>=sizeof header_b64) return 0;
  memcpy(header_b64, hb64, hlen); header_b64[hlen]=0;

  if (strcmp(header_b64, JWT_HEADER_B64) != 0) return 0;

  char signing_input[2000];
  if (snprintf(signing_input, sizeof signing_input, "%.*s", (int)(p2 - jwt), jwt) <= 0) return 0;

 
  unsigned char mac[32]; hmac_sha256((const unsigned char*)JWT_SECRET, strlen(JWT_SECRET),
                                     (const unsigned char*)signing_input, strlen(signing_input), mac);
  char sig_b64_calc[100]; b64url_enc(mac, 32, sig_b64_calc, sizeof sig_b64_calc);


  const char *sig_b64_tok = p2 + 1;
  if (strcmp(sig_b64_calc, sig_b64_tok) != 0) return 0;


  char payload_b64[1500];
  if (plen >= sizeof payload_b64) return 0;
  memcpy(payload_b64, p1+1, plen); payload_b64[plen]=0;

  unsigned char payload_raw[2000];
  int paylen = b64url_dec(payload_b64, payload_raw, sizeof payload_raw);
  if (paylen <= 0) return 0;
  payload_raw[paylen]=0;


  long exp=0;
  if (!parse_json_long((char*)payload_raw, "exp", &exp)) return 0;
  if ((long)time(NULL) > exp) return 0;


  if (key_out && key_outsz>0) parse_json_str((char*)payload_raw, "key", key_out, key_outsz);
  if (val_out && val_outsz>0) parse_json_str((char*)payload_raw, "value", val_out, val_outsz);
  if (filename_out && filename_outsz>0) parse_json_str((char*)payload_raw, "filename", filename_out, filename_outsz);
  return 1;
}


static void get_origin(struct mg_http_message *hm, char *out, size_t outsz) {
  struct mg_str *oh = mg_http_get_header(hm, "Origin");
  if (!oh || outsz == 0) { if (outsz) out[0] = 0; return; }
  size_t n = (size_t) oh->len; if (n >= outsz) n = outsz - 1;
  memcpy(out, oh->buf, n); out[n] = 0;
}

static int is_safe_filename(const char *name) {
  if (!name || !*name) return 0;
  if (strstr(name, "..")) return 0;
  if (strchr(name, '/')) return 0;
  if (strchr(name, '\\')) return 0;
  return 1;
}

static void reply_options(struct mg_connection *c, struct mg_http_message *hm) {
  char origin[256] = {0};
  get_origin(hm, origin, sizeof origin);
  if (!origin[0]) strcpy(origin, "http://127.0.0.1:8080");
  char hdr[800];
  snprintf(hdr, sizeof hdr,
    "Access-Control-Allow-Origin: %s\r\n"
    "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
    "Access-Control-Allow-Headers: Content-Type, X-Filename, Authorization, X-Confirm-JWT\r\n"
    "Access-Control-Expose-Headers: Content-Disposition\r\n",
    origin
  );
  mg_http_reply(c, 204, hdr, "");
}

static void reply_json(struct mg_connection *c, struct mg_http_message *hm,
                       int status, const char *extra_headers, const char *body_fmt, ...) {
  char origin[256] = {0};
  get_origin(hm, origin, sizeof origin);
  if (!origin[0]) strcpy(origin, "http://127.0.0.1:8080");

  char hdr[1400];
  snprintf(hdr, sizeof hdr,
    "Content-Type: application/json\r\n"
    "Access-Control-Allow-Origin: %s\r\n"
    "Access-Control-Expose-Headers: Content-Disposition\r\n"
    "%s",
    origin, extra_headers ? extra_headers : ""
  );

  char body[8192];
  va_list ap; va_start(ap, body_fmt);
  vsnprintf(body, sizeof body, body_fmt, ap);
  va_end(ap);

  mg_http_reply(c, status, hdr, "%s", body);
}

static void reply_file_download(struct mg_connection *c, struct mg_http_message *hm,
                                const char *filepath, const char *download_name) {
  char origin[256] = {0};
  get_origin(hm, origin, sizeof origin);
  if (!origin[0]) strcpy(origin, "http://127.0.0.1:8080");

  FILE *fp = fopen(filepath, "rb");
  if (!fp) { reply_json(c, hm, 404, NULL, "{ \"error\": \"not_found\" }"); return; }

  fseek(fp, 0, SEEK_END);
  long fsize = ftell(fp);
  fseek(fp, 0, SEEK_SET);

  char *buf = (char *) malloc((size_t) fsize);
  if (!buf) { fclose(fp); reply_json(c, hm, 500, NULL, "{ \"error\": \"oom\" }"); return; }
  fread(buf, 1, (size_t) fsize, fp);
  fclose(fp);

  char hdr[1024];
  snprintf(hdr, sizeof hdr,
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=\"%s\"\r\n"
    "Access-Control-Allow-Origin: %s\r\n"
    "Access-Control-Expose-Headers: Content-Disposition\r\n",
    download_name, origin
  );

  mg_http_reply(c, 200, hdr, "%.*s", (int) fsize, buf);
  free(buf);
}


static void list_files_json(char *json, size_t jsz, const char *dir) {
  size_t pos = 0; int first = 1;
  pos += snprintf(json + pos, jsz - pos, "[");
#if defined(_WIN32)
  struct _finddata_t c_file; intptr_t hFile;
  char pattern[300]; snprintf(pattern, sizeof pattern, "%s\\*.*", dir);
  if ((hFile = _findfirst(pattern, &c_file)) != -1L) {
    do {
      if (strcmp(c_file.name, ".") == 0 || strcmp(c_file.name, "..") == 0) continue;
      if (!(c_file.attrib & _A_SUBDIR)) {
        pos += snprintf(json + pos, jsz - pos, "%s\"%s\"", first ? "" : ",", c_file.name);
        first = 0;
      }
    } while (_findnext(hFile, &c_file) == 0);
    _findclose(hFile);
  }
#else
  DIR *d = opendir(dir);
  if (d) {
    struct dirent *dd;
    while ((dd = readdir(d)) != NULL) {
      if (strcmp(dd->d_name, ".") == 0 || strcmp(dd->d_name, "..") == 0) continue;
      if (dd->d_type != DT_DIR) {
        pos += snprintf(json + pos, jsz - pos, "%s\"%s\"", first ? "" : ",", dd->d_name);
        first = 0;
      }
    }
    closedir(d);
  }
#endif
  pos += snprintf(json + pos, jsz - pos, "]");
}



static void fn(struct mg_connection *c, int ev, void *ev_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;

    if (mg_strcasecmp(hm->method, mg_str("OPTIONS")) == 0) {
      reply_options(c, hm);
      return;
    }

  
    if (mg_strcmp(hm->uri, mg_str("/login")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      issue_session_token();
      reply_json(c, hm, 200, NULL,
        "{ \"status\":\"ok\", \"token\":\"%s\", \"expires_in\": %d }",
        g_session_token, SESSION_TTL_SEC);
      return;
    }


    if (mg_strcmp(hm->uri, mg_str("/auth/renew")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      if (!validate_session(hm)) {
        reply_json(c, hm, 401, NULL, "{ \"error\": \"unauthorized\" }");
        return;
      }
      issue_session_token();
      reply_json(c, hm, 200, NULL,
        "{ \"status\":\"ok\", \"token\":\"%s\", \"expires_in\": %d }",
        g_session_token, SESSION_TTL_SEC);
      return;
    }


    if (!validate_session(hm)) {
      reply_json(c, hm, 401, NULL, "{ \"error\": \"unauthorized\" }");
      return;
    }

    
    if (mg_strcmp(hm->uri, mg_str("/data")) == 0) {
      const char *upload_dir = "uploads";
      MKDIR(upload_dir);
      char files_json[8192]; files_json[0] = 0;
      list_files_json(files_json, sizeof files_json, upload_dir);

      char body[16384];
      snprintf(body, sizeof body,
  "{"
  "  \"generalSettings\": {"
  "    \"frequency\":        { \"value\": %ld,  \"readOnly\": false, \"min\": 50,  \"max\": 100, \"position\": 2 },"
  "    \"something1\":       { \"value\": %ld, \"type\":\"textbox\",  \"readOnly\": false, \"min\": 200, \"position\": 1 },"
  "    \"something2\":       { \"value\": %ld, \"readOnly\": false, \"min\": 200, \"position\": 7 },"
  "    \"something3\":       { \"value\": %ld, \"readOnly\": false, \"min\": 200, \"position\": 8 },"
  "    \"something4\":       { \"value\": %ld, \"readOnly\": false, \"min\": 200, \"position\": 9 },"
  "    \"selectedOption1\":  { \"value\": \"Option 3\", \"readOnly\": true,  \"position\": 3 },"
  "    \"selectedOption2\":  { \"value\": \"Option 3\", \"readOnly\": false, \"position\": 10 },"
  "    \"selectedOption3\":  { \"value\": \"Option 3\", \"readOnly\": false, \"position\": 11 },"
  "    \"selectedOption4\":  { \"value\": \"Option 3\", \"readOnly\": true,  \"position\": 12 },"
  "    \"checkboxStatus5\":  { \"value\": %s, \"readOnly\": false, \"position\": 4 },"
  "    \"toggleStatus\":     { \"value\": false, \"readOnly\": true,  \"position\": 6 },"
  "    \"mySelect\": {"
  "      \"value\": %d,"
  "      \"readOnly\": false,"
  "      \"position\": 5,"
  "      \"options\": ["
  "        {\"option\": \"s1\", \"value\": 0},"
  "        {\"option\": \"s2\", \"value\": 1},"
  "        {\"option\": \"s3\", \"value\": 2}"
  "      ]"
  "    },"
  "    \"downloadSample\":    { \"type\": \"download\", \"value\": \"sample.txt\", \"readOnly\": false, \"position\": 13 },"
  "    \"deviceConfigUpload\":{ \"type\": \"file\",     \"readOnly\": false, \"position\": 14 }"
  "  },"
  "  \"menuData\": ["
  "    {"
  "      \"name\": \"System Settings\","
  "      \"subMenus\": ["
  "        {"
  "          \"name\": \"Networking\","
  "          \"subMenus\": ["
  "            {\"name\": \"Ethernet\", \"subMenus\": [\"Static IP\", \"DHCP\", \"VLAN\"]},"
  "            {\"name\": \"Wi-Fi\",    \"subMenus\": [\"SSID\", \"Password\", \"Security\"]}"
  "          ]"
  "        },"
  "        {\"name\": \"Display\", \"subMenus\": [\"Brightness\", \"Resolution\"]}"
  "      ]"
  "    },"
  "    {"
  "      \"name\": \"User Profile\","
  "      \"subMenus\": [{\"name\": \"Account\", \"subMenus\": [\"Username\", \"Password\"]}, \"Preferences\"]"
  "    },"
  "    {\"name\": \"Customer Support\", \"subMenus\": [\"Ticket\", \"Contact\"]}"
  "  ],"
  "  \"serverFiles\": %s"
  "}", g_settings.frequency, g_settings.something1, g_settings.something2, g_settings.something3, g_settings.something4,
   g_settings.checkboxStatus5 ? "true" : "false",
   g_settings.mySelect,
   files_json);

      reply_json(c, hm, 200, NULL, "%s", body);
      return;
    }

    // /upload_start - New endpoint to request JWT for file upload
    if (mg_strcmp(hm->uri, mg_str("/upload_start")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      char key[128] = {0}, filename[256] = {0};
      mg_http_get_var(&hm->body, "key", key, sizeof(key));
      mg_http_get_var(&hm->body, "filename", filename, sizeof(filename));
      if (key[0] == 0 || filename[0] == 0) {
        reply_json(c, hm, 400, NULL, "{ \"error\": \"missing key or filename\" }");
        return;
      }
      char jwt[2200]; jwt[0]=0;
      if (!jwt_create_upload_confirm(key, filename, jwt, sizeof jwt)) {
        reply_json(c, hm, 500, NULL, "{ \"error\": \"jwt_build_failed\" }");
        return;
      }
      reply_json(c, hm, 200, NULL, "{ \"status\":\"ok\", \"confirm_jwt\":\"%s\", \"expires_in\":30 }", jwt);
      return;
    }

    
    if (mg_strcmp(hm->uri, mg_str("/upload_confirm")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      struct mg_str *jwt_header = mg_http_get_header(hm, "X-Confirm-JWT");
      struct mg_str *filename_header = mg_http_get_header(hm, "X-Filename");
      
      if (!jwt_header || !filename_header) {
        reply_json(c, hm, 400, NULL, "{ \"error\": \"missing headers\" }");
        return;
      }
      
      char jwt[2200] = {0}, ckey[256] = {0}, filename[256] = {0};
      strncpy(jwt, jwt_header->buf, MIN(sizeof(jwt) - 1, jwt_header->len));
      
      if (!jwt_verify_and_extract(jwt, ckey, sizeof(ckey), NULL, 0, filename, sizeof(filename))) {
        reply_json(c, hm, 403, NULL, "{ \"error\": \"invalid_or_expired\" }");
        return;
      }

      if (!is_safe_filename(filename)) {
        reply_json(c, hm, 400, NULL, "{ \"error\": \"bad_filename\" }");
        return;
      }

      const char *upload_dir = "uploads";
      MKDIR(upload_dir);
      char path[512];
      snprintf(path, sizeof(path), "%s/%s", upload_dir, filename);

      FILE *fp = fopen(path, "wb");
      if (fp) {
        fwrite(hm->body.buf, 1, hm->body.len, fp);
        fclose(fp);
        reply_json(c, hm, 200, NULL, "{ \"status\": \"ok\", \"file\": \"%s\" }", path);
      } else {
        reply_json(c, hm, 500, NULL, "{ \"error\": \"write_failed\" }");
      }
      return;
    }


    
    if (mg_strcmp(hm->uri, mg_str("/set")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      char key[128] = {0}, value[512] = {0};
      mg_http_get_var(&hm->body, "key", key, sizeof(key));
      mg_http_get_var(&hm->body, "value", value, sizeof(value));
      if (key[0] == 0) {
        reply_json(c, hm, 400, NULL, "{ \"error\": \"missing key\" }");
        return;
      }
      char jwt[2200]; jwt[0]=0;
      if (!jwt_create_confirm(key, value, jwt, sizeof jwt)) {
        reply_json(c, hm, 500, NULL, "{ \"error\": \"jwt_build_failed\" }");
        return;
      }
      reply_json(c, hm, 200, NULL, "{ \"status\":\"ok\", \"confirm_jwt\":\"%s\", \"expires_in\":30 }", jwt);
      return;
    }

    if (mg_strcmp(hm->uri, mg_str("/confirm")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      char jwt[3000] = {0};
      mg_http_get_var(&hm->body, "jwt", jwt, sizeof(jwt));
      if (jwt[0]==0) { reply_json(c, hm, 400, NULL, "{ \"error\": \"missing_jwt\" }"); return; }

      char ckey[256]={0}, cval[512]={0};
      if (!jwt_verify_and_extract(jwt, ckey, sizeof ckey, cval, sizeof cval, NULL, 0)) {
        reply_json(c, hm, 403, NULL, "{ \"error\": \"invalid_or_expired\" }");
        return;
      }

      
      apply_setting_change(ckey, cval);

      reply_json(c, hm, 200, NULL, "{ \"status\": \"ok\", \"message\": \"Change confirmed\" }");
      return;
    }

    
    if (mg_strcmp(hm->uri, mg_str("/upload")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
      const char *upload_dir = "uploads";
      MKDIR(upload_dir);

      struct mg_str *hdr = mg_http_get_header(hm, "X-Filename");
      char filename[256] = "uploaded.bin";
      if (hdr != NULL) {
        size_t len = hdr->len < sizeof(filename) - 1 ? hdr->len : sizeof(filename) - 1;
        memcpy(filename, hdr->buf, len);
        filename[len] = '\0';
      }
      if (!is_safe_filename(filename)) {
        reply_json(c, hm, 400, NULL, "{ \"error\": \"bad_filename\" }");
        return;
      }

      char path[512];
      snprintf(path, sizeof(path), "%s/%s", upload_dir, filename);

      FILE *fp = fopen(path, "wb");
      if (fp) {
        fwrite(hm->body.buf, 1, hm->body.len, fp);
        fclose(fp);
        reply_json(c, hm, 200, NULL, "{ \"status\": \"ok\", \"file\": \"%s\" }", path);
      } else {
        reply_json(c, hm, 500, NULL, "{ \"error\": \"write_failed\" }");
      }
      return;
    }

    
    if (mg_strcmp(hm->uri, mg_str("/files")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("GET")) == 0) {
      const char *upload_dir = "uploads";
      MKDIR(upload_dir);
      char arr[8192]; arr[0] = 0;
      list_files_json(arr, sizeof arr, upload_dir);
      reply_json(c, hm, 200, NULL, "{ \"files\": %s }", arr);
      return;
    }

    
    if (mg_strcmp(hm->uri, mg_str("/download")) == 0 &&
        mg_strcasecmp(hm->method, mg_str("GET")) == 0) {
      char fileparam[256] = {0};
      mg_http_get_var(&hm->query, "file", fileparam, sizeof(fileparam));
      if (!is_safe_filename(fileparam)) {
        reply_json(c, hm, 400, NULL, "{ \"error\": \"bad_filename\" }");
        return;
      }
      char path[512]; snprintf(path, sizeof(path), "uploads/%s", fileparam);
      reply_file_download(c, hm, path, fileparam);
      return;
    }

    
    reply_json(c, hm, 404, NULL, "{ \"error\": \"not_found\" }");
  }
}

int main(void) {
  srand((unsigned) time(NULL));
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  const char *url = "http://0.0.0.0:8000";
  if (mg_http_listen(&mgr, url, fn, NULL) == NULL) {
    fprintf(stderr, "Failed to start server on %s\n", url);
    return 1;
  }

  issue_session_token();
  printf("Server running at %s\n", url);
  printf("DEV session token: %s\n", g_session_token);
  for (;;) mg_mgr_poll(&mgr, 1000);
  mg_mgr_free(&mgr);
  return 0;
}
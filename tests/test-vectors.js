// Published RFC vectors, plus key pairs generated only for these tests.
// Never use any key in this file for real tokens.

// RFC 7515 Appendix A.1 (the same token appears in RFC 7519 section 3.1).
export const RFC_HS256 = {
  token:
    'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.' +
    'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.' +
    'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  secretBase64Url:
    'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow',
  payload: { iss: 'joe', exp: 1300819380, 'http://example.com/is_root': true },
};

// RFC 7519 section 6.1: an unsecured JWT.
export const RFC_UNSECURED =
  'eyJhbGciOiJub25lIn0.' +
  'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.';

export const HMAC_SECRET = 'a-test-secret-that-is-long-enough-for-hs512-because-it-has-64-bytes!';

export const RSA_KEYS = {
  publicKey: `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4LuuFkqWCk2eFLfT9HTp
rRxDCzuDdVg6iik3kd7ANd6V8f/Wy+N2siGYTF7Kk1ytX37PtaWqc8hZ46uyj1G8
YkGWVaDVnHnjkvTpPfUmE7Yk5T1JniH80atGyJBG3C38DmRIhGs+6JM63pt3BmVl
ycEmbLT00xHPEF869kycTCGBXLPPJoUxFFpLXjKUNeGfYYnNJI9OBlqQ/ZnlqtfO
Bd7LbtIrMhsioozSFbI792NND7aFJobojCsqWvv+nX+Om3S5QGg4QpJtLNiNCqbp
0R2LphFfSsb7q/sQRrjViGBx8AWwgo6CLHHs1vJkqp5zztAg2pLFHnewngguaJuL
5wIDAQAB
-----END PUBLIC KEY-----`,
  privateKey: `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDgu64WSpYKTZ4U
t9P0dOmtHEMLO4N1WDqKKTeR3sA13pXx/9bL43ayIZhMXsqTXK1ffs+1papzyFnj
q7KPUbxiQZZVoNWceeOS9Ok99SYTtiTlPUmeIfzRq0bIkEbcLfwOZEiEaz7okzre
m3cGZWXJwSZstPTTEc8QXzr2TJxMIYFcs88mhTEUWkteMpQ14Z9hic0kj04GWpD9
meWq184F3stu0isyGyKijNIVsjv3Y00PtoUmhuiMKypa+/6df46bdLlAaDhCkm0s
2I0KpunRHYumEV9Kxvur+xBGuNWIYHHwBbCCjoIscezW8mSqnnPO0CDaksUed7Ce
CC5om4vnAgMBAAECggEAH26F2TlNBfDi2MFN7vrBH29R/eAGMWM0gNQQoSF3XwbG
5bt41o3LBqawjzySIbfhycxJ5H02ELk8v/KTkqcFwvUAapvdnzk5t/lIJrHDGxkB
ImIxieFKuSU297XyKzkamrAHp877fqTvpBM4u6zH5pwnXHyXYhleDXX8SwGJD2k8
YXy5B1Mx7/zq6FvLICGKUF2SlhH3+7uIlB6EPOF6d8fbXt10b6X5dJlY5VKKtpYQ
5SNQzeegnmg+LwbQ+jbb+b2fCPhcSZ69psx3N5nxVZlzJr6TGKGe0LjhxDpku5Gt
hwxPi3Z2UHeHUmgBqM9M3YmXDFa4/85CzZit/JRZFQKBgQD+W6TKUEJxl38ZO0i4
BWwNhv+iLYF+bWyl3479znjS8Ntz3lj40UtLkdFJKdqQs0JE+f1SrfCi6NvaL4fl
9Fe4MyGRJ8e7XNFSODeZJdM5hZiprpK9nq8YkUsNLaNILtAPGN/YEBtNmg3RevJc
eo+4BkdCQ5Mg9rxEXUEzF899AwKBgQDiLxPpICdx5qxVkM7GN1IJWrQXHh7B70CN
EUkpuXVpbkrXFyCvyh/iwsUqcCSVe5VKVeg/3bWzWI6/CO3JYR4rOqiWd98l83Y/
n/8dPGSnpSwAaIx76CEoBK73D/AMraQ43wAWe7Z/KF0fCwtDHjK+KWzwNKFmaJNV
K1GycmGmTQKBgBJ0bcFsD1YUitk2zvDjG9Ljb5rBuHqGz/I9BS/vEh8j8Jg4krYC
4XarLscjLUOAbhd5F+Mu0Z3QTVtIRZDuqIqp0w6oFzrF4j4X7BjFgMzUn534F5eA
cu3SZOKg5A7xrpDZ2ivgB0sbGVOQmxMQpWrRscviAUPMAx7msTtWx+wnAoGBAKwJ
kuNnCZmhEsOieSRbP5LN4t0Sk+J+0GJ8G2IZJi0jLtmbRclvvAEGlGFLGwh4D32T
CixJvsLDQRAdAoCB1iibXU/VrW14WSDb2XerUAQTpfxJiVFVpqKBrXNONA/wo1B+
jdqMDqt5UBskk1Rhy8bIS4wI/BqgwC+v21wXlB6hAoGACvEME9iQjLZu9YwyEPOQ
cxVVK5V2lHRC78fhZtTM6wXcmq1pzv7rIFEg+6td27ufRNBy2LBC61zY7U0sfCBR
oVJqMi+C1Z7KzmuQeWAPpbDde1zq+1RnhxilR4h9q0k9W93jG3kxC00LQIV0Z7mj
a7BTvbNvPdOnjXkU8yeFLB8=
-----END PRIVATE KEY-----`,
};

export const EC_KEYS = {
  publicKey: `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmXA2J3NXBPcsbInS9Ar26AhItmUl
AutA7dnE/0WxX59cWHOQYe73eOXZT4ESVyJVG3eyK3Rgv3xzusHCH+klLA==
-----END PUBLIC KEY-----`,
  privateKey: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKyFjunDvo5gbMLGR
WwhE2ZeF4rxptMhctnuPtYKcHfahRANCAASZcDYnc1cE9yxsidL0CvboCEi2ZSUC
60Dt2cT/RbFfn1xYc5Bh7vd45dlPgRJXIlUbd7IrdGC/fHO6wcIf6SUs
-----END PRIVATE KEY-----`,
};

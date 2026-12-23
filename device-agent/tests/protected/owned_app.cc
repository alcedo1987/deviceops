// Owned OS test target, never linked into a release agent or issuer.
#include <cstring>
#include <unistd.h>
int main() {
  char b[6]{};
  size_t n = 0;
  while (n < 6) {
    auto r = read(0, b + n, 6 - n);
    if (r <= 0)
      return 2;
    n += r;
  }
  if (std::memcmp(b, "START\n", 6) != 0)
    return 3;
  const char out[] = "RS4_OWNED_STARTED\n";
  return write(1, out, sizeof(out) - 1) == sizeof(out) - 1 ? 0 : 4;
}

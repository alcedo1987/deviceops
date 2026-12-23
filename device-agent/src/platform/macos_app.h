#pragma once

#if defined(__APPLE__)
bool macos_is_packaged_agent_app();
int macos_run_agent_app(int (*run_agent)(int, char**), void (*request_stop)());
#endif

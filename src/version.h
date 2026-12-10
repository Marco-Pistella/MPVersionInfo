#include "farversion.hpp"

#define PLUGIN_MAJOR_VER 1
#define PLUGIN_MINOR_VER 0
#define PLUGIN_BUILD 1
#define PLUGIN_DESC L"File version information, based on CrFileVerInfo"
#define PLUGIN_NAME L"MPVersionInfo"
#define PLUGIN_FILENAME L"MPVersionInfo.dll"
#define PLUGIN_COPYRIGHT L"Copyright (c) 2026 Marco Pistella"
#define PLUGIN_AUTHOR L"Marco Pistella"
#define PLUGIN_VERSION MAKEFARVERSION(PLUGIN_MAJOR_VER, PLUGIN_MINOR_VER, PLUGIN_BUILD, 0, VS_RELEASE)

// Minimum build of Far Manager 3 the plugin will load in.
// Defaults to the build of the SDK headers in .\common (structures are laid out
// exactly as in that build). Can be lowered at your own risk with
// -DPLUGIN_MIN_FAR_BUILD=<n> (see build.bat, variable MINFAR).
#ifndef PLUGIN_MIN_FAR_BUILD
#define PLUGIN_MIN_FAR_BUILD FARMANAGERVERSION_BUILD
#endif

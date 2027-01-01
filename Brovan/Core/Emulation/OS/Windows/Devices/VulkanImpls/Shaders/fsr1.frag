#version 450
#extension GL_GOOGLE_include_directive : require
#define A_GPU 1
#define A_GLSL 1
#define FSR_EASU_F 1
#include "ffx_a.h"
#include "ffx_fsr1.h"

layout(binding = 0) uniform sampler2D source;
layout(location = 0) out vec4 color;
layout(constant_id = 0) const uint inputWidth = 1;
layout(constant_id = 1) const uint inputHeight = 1;
layout(constant_id = 2) const uint outputWidth = 1;
layout(constant_id = 3) const uint outputHeight = 1;
layout(constant_id = 4) const bool srgb = false;
layout(constant_id = 5) const bool sharpened = false;

// EASU expects perceptual values. An sRGB sampler returns linear light.
vec4 perceptual(vec4 v)
{
    return srgb ? sqrt(v) : v;
}

vec4 FsrEasuRF(vec2 p) { return perceptual(textureGather(source, p, 0)); }
vec4 FsrEasuGF(vec2 p) { return perceptual(textureGather(source, p, 1)); }
vec4 FsrEasuBF(vec2 p) { return perceptual(textureGather(source, p, 2)); }

void main()
{
    uvec4 c0, c1, c2, c3;
    FsrEasuCon(c0, c1, c2, c3, inputWidth, inputHeight, inputWidth, inputHeight, outputWidth, outputHeight);
    vec3 rgb;
    FsrEasuF(rgb, uvec2(gl_FragCoord.xy), c0, c1, c2, c3);
    color = vec4(srgb && !sharpened ? rgb * rgb : rgb, 1.0);
}

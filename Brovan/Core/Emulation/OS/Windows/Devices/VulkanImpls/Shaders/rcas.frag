#version 450
#extension GL_GOOGLE_include_directive : require
#define A_GPU 1
#define A_GLSL 1
#define FSR_RCAS_F 1
#include "ffx_a.h"

layout(binding = 0) uniform sampler2D source;
layout(location = 0) out vec4 color;
layout(constant_id = 4) const bool srgb = false;

// fsr1.frag leaves perceptual values here. A fetch outside the picture is undefined.
vec4 FsrRcasLoadF(ivec2 p) { return texelFetch(source, clamp(p, ivec2(0), textureSize(source, 0) - 1), 0); }
void FsrRcasInputF(inout float r, inout float g, inout float b) {}

#include "ffx_fsr1.h"

void main()
{
    // The strength of AMD's sample, in stops below the strongest.
    uvec4 strength;
    FsrRcasCon(strength, 0.25);
    vec3 rgb;
    FsrRcasF(rgb.r, rgb.g, rgb.b, uvec2(gl_FragCoord.xy), strength);
    color = vec4(srgb ? rgb * rgb : rgb, 1.0);
}

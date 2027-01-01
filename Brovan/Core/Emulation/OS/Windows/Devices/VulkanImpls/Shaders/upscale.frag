#version 450
layout(location = 0) in vec2 uv;
layout(location = 0) out vec4 color;
layout(binding = 0) uniform sampler2D source;

float luma(vec3 rgb)
{
    return dot(rgb, vec3(0.25, 0.5, 0.25));
}

void main()
{
    vec2 size = vec2(textureSize(source, 0));
    vec2 pixel = uv * size - 0.5;
    vec2 f = fract(pixel);
    vec2 p = (floor(pixel) + 0.5) / size;
    vec3 a = textureLodOffset(source, p, 0, ivec2(0, 0)).rgb;
    vec3 b = textureLodOffset(source, p, 0, ivec2(1, 0)).rgb;
    vec3 c = textureLodOffset(source, p, 0, ivec2(0, 1)).rgb;
    vec3 d = textureLodOffset(source, p, 0, ivec2(1, 1)).rgb;

    // Interpolate along the more continuous diagonal.
    float ad = abs(luma(a - d));
    float bc = abs(luma(b - c));
    float weight = (bc - ad) / (ad + bc + 0.04);
    vec3 base = mix(mix(a, b, f.x), mix(c, d, f.x), f.y);
    float alongAD = min(f.x, f.y) - f.x * f.y;
    float alongBC = min(f.x, 1.0 - f.y) - f.x * (1.0 - f.y);
    vec3 edge = base + 0.8 * weight * (weight > 0.0 ? alongAD : alongBC) * (a - b - c + d);

    vec3 blur = textureLodOffset(source, uv, 0, ivec2(-1, 0)).rgb
              + textureLodOffset(source, uv, 0, ivec2(1, 0)).rgb
              + textureLodOffset(source, uv, 0, ivec2(0, -1)).rgb
              + textureLodOffset(source, uv, 0, ivec2(0, 1)).rgb;
    vec3 low = min(min(a, b), min(c, d));
    vec3 high = max(max(a, b), max(c, d));
    float strength = 0.42 - 0.24 * luma(high - low);
    color = vec4(clamp(edge + strength * (base - 0.25 * blur), low, high), 1.0);
}

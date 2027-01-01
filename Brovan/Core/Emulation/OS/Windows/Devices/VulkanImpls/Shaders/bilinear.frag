#version 450
layout(location = 0) in vec2 uv;
layout(location = 0) out vec4 color;
layout(binding = 0) uniform sampler2D source;

void main()
{
    color = vec4(textureLod(source, uv, 0.0).rgb, 1.0);
}

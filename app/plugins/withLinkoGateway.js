const {
  withSettingsGradle,
  withProjectBuildGradle
} = require("@expo/config-plugins");

const GATEWAY_INCLUDE = "include ':gateway'\\nproject(':gateway').projectDir = new File(rootProject.projectDir, '../../android/gateway')";
const MOBILE_REPOSITORY_BLOCK =
  "allprojects { repositories { maven { url uri(new File(rootProject.projectDir, '../../android/mobile-repo')) } } }";

function withGatewayProject(config) {
  config = withSettingsGradle(config, (mod) => {
    if (!mod.modResults.contents.includes("project(':gateway')")) {
      mod.modResults.contents += `\\n// Linko native gateway library\\n${GATEWAY_INCLUDE}\\n`;
    }
    return mod;
  });

  config = withProjectBuildGradle(config, (mod) => {
    if (!mod.modResults.contents.includes("android/mobile-repo")) {
      mod.modResults.contents += `\\n// Local Maven repository containing the generated Go Android binding\\n${MOBILE_REPOSITORY_BLOCK}\\n`;
    }
    return mod;
  });

  return config;
}

module.exports = withGatewayProject;

const {
  withSettingsGradle,
  withProjectBuildGradle,
  withAppBuildGradle
} = require("@expo/config-plugins");

const GATEWAY_INCLUDE = "include ':gateway'\nproject(':gateway').projectDir = new File(rootProject.projectDir, '../../android/gateway')";
const MOBILE_REPOSITORY_BLOCK =
  "allprojects { repositories { maven { url uri(new File(rootProject.projectDir, '../../android/mobile-repo')) } } }";

function withGatewayProject(config) {
  config = withSettingsGradle(config, (mod) => {
    if (!mod.modResults.contents.includes("project(':gateway')")) {
      mod.modResults.contents += `\n// Linko native gateway library\n${GATEWAY_INCLUDE}\n`;
    }
    return mod;
  });

  config = withProjectBuildGradle(config, (mod) => {
    if (!mod.modResults.contents.includes("android/mobile-repo")) {
      mod.modResults.contents += `\n// Local Maven repository containing the generated Go Android binding\n${MOBILE_REPOSITORY_BLOCK}\n`;
    }
    return mod;
  });

  // The gateway module compiles against the Go AAR, but Android library AARs
  // do not embed nested AAR dependencies. Add it directly to the app so DEX
  // packaging includes com.linko.mobile.Mobile at runtime.
  config = withAppBuildGradle(config, (mod) => {
    const dependency = 'implementation "com.linko.mobile:mobile:0.1.1"';
    if (!mod.modResults.contents.includes(dependency)) {
      mod.modResults.contents += `\n// Linko Go mobile runtime required by the gateway module\ndependencies { ${dependency} }\n`;
    }
    return mod;
  });

  return config;
}

module.exports = withGatewayProject;

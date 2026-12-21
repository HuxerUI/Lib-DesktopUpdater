export module desktopupdater.packaging;

import std;
import mcpp;

namespace huxerui::desktopupdater::packaging {
namespace fs = std::filesystem;

inline bool linux_desktop() {
  return std::string_view(mcpp::target_os()) == "linux" && std::string_view(mcpp::target_env()) != "android";
}

inline bool requested() {
  const std::string_view format = mcpp::pack_format();
  return format == "portable-zip" || format == "portable-tgz";
}

inline bool register_formats(bool dependency, std::string target = {}, std::string id = {}) {
  if (!linux_desktop()) return true;
  mcpp::provides_pack_format("portable-zip");
  mcpp::provides_pack_format("portable-tgz");
  if (!requested()) return true;

  const fs::path stage(mcpp::pack_stage_dir());
  if (stage.empty()) {
    mcpp::warning("Portable packaging requires an mcpp application staging directory");
    return false;
  }
  const auto script = (fs::path(__FILE__).parent_path().parent_path() / "Package.cmake").string();
  const auto extension = std::string_view(mcpp::pack_format()) == "portable-zip" ? ".zip" : ".tar.gz";
  // The dependency's package name and target belong to the library. The
  // staged application provides its own name, entry point and final inputs.
  const auto stem = dependency ? stage.filename().string() : target + "-linux-" + mcpp::target_arch();
  const auto output = (fs::path(mcpp::out_dir()) / (stem + extension)).string();
  mcpp::action action;
  action.id = "desktopupdater.portable";
  action.role = mcpp::roles::artifact;
  action.description = "Package Linux portable application";
  action.input(script.c_str()).input((stage / "mcpp-package.json").string().c_str());
  action.input((fs::path(script).parent_path() / "VendoredRuntime.cmake").string().c_str());
  action.arg("cmake").arg("-DSTAGE=${mcpp.stage_dir}");
  if (dependency) {
    // Only the root build program receives graph_file(). Find the public
    // project manifest enclosing target/dist and verify its owner at pack time.
    for (auto dir = stage.parent_path(); dir.has_relative_path(); dir = dir.parent_path()) {
      const auto manifest = dir / "mcpp.toml";
      if (!fs::is_regular_file(manifest)) continue;
      action.input(manifest.string().c_str()).arg(("-DAPP_MANIFEST=" + manifest.string()).c_str());
      break;
    }
    action.input(stage.string().c_str());
  } else {
    action.input(("${mcpp.target_file:" + target + "}").c_str()).input(mcpp::graph_file());
    action.arg(("-DGRAPH=" + std::string(mcpp::graph_file())).c_str())
        .arg(("-DAPP_ID=" + id).c_str()).arg(("-DPROGRAM=" + target).c_str());
  }
  action.arg(("-DOUTPUT=" + output).c_str()).arg("-P").arg(script.c_str());
  action.output(output.c_str());
  action.submit();
  return true;
}

/// Register application formats only when the updater is a dependency.
export inline bool provide() {
  return *mcpp::graph_file() || register_formats(true);
}

/// Compatibility for existing explicit registrations and standalone host-module users.
export inline bool configure(std::string target = mcpp::package_name(), std::string id = {}) {
  if (!linux_desktop()) return true;
  if (!*mcpp::dep_dir("Lib-DesktopUpdater")) return register_formats(false, target, id);
  if (!target.empty()) mcpp::pack_program(target.c_str());
  if (!requested() || id.empty()) return true;
  // A fresh pack stage is shared with the dependency. This optional override
  // is excluded from the archive and never written to the application source.
  const fs::path stage(mcpp::pack_stage_dir());
  if (stage.empty() || id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
                          != std::string::npos) return false;
  const auto override_file = stage / ".huxerui-portable-id";
  if (fs::symlink_status(override_file).type() != fs::file_type::not_found) return false;
  std::ofstream stream(override_file);
  stream << id;
  stream.close();
  return stream.good();
}

} // namespace huxerui::desktopupdater::packaging

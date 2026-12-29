// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Open explicit environment variable and working directory capability contract.
pub(open) trait Env {
  /// Lookup an environment variable by name.
  fn get_var(Self, String) -> String?

  /// Return a snapshot of all visible environment variables.
  fn vars(Self) -> Map[String, String]

  /// Return the current working directory.
  fn cwd(Self) -> String
}

///|
/// Host process environment backed by `moonbitlang/core/env`.
pub struct OsEnv {
  priv_tag : Int32
}

///|
/// Create an `OsEnv`.
pub fn OsEnv::new() -> OsEnv {
  { priv_tag: 0, }
}

///|
pub impl Env for OsEnv with fn get_var(_self, name) {
  @coreenv.get_env_var(name)
}

///|
pub impl Env for OsEnv with fn vars(_self) {
  @coreenv.get_env_vars()
}

///|
pub impl Env for OsEnv with fn cwd(_self) {
  @coreenv.current_dir().unwrap_or("/")
}

///|
/// Isolated in-memory environment for deterministic tests across all targets.
pub struct MapEnv {
  entries : Map[String, String]
  mut dir : String
}

///|
/// Create a `MapEnv` with optional initial `entries` and `cwd`.
pub fn MapEnv::new(
  entries~ : Map[String, String] = Map([]),
  cwd~ : String = "/",
) -> MapEnv {
  let copy : Map[String, String] = Map([])
  for k, v in entries {
    copy[k] = v
  }
  { entries: copy, dir: cwd, }
}

///|
/// Set or overwrite a variable in this `MapEnv`.
pub fn MapEnv::set_var(self : MapEnv, name : String, value : String) -> Unit {
  self.entries[name] = value
}

///|
/// Remove a variable from this `MapEnv`.
pub fn MapEnv::unset_var(self : MapEnv, name : String) -> Unit {
  self.entries.remove(name)
}

///|
/// Change the simulated working directory.
pub fn MapEnv::set_cwd(self : MapEnv, dir : String) -> Unit {
  self.dir = dir
}

///|
pub impl Env for MapEnv with fn get_var(self, name) {
  self.entries.get(name)
}

///|
pub impl Env for MapEnv with fn vars(self) {
  let copy : Map[String, String] = Map([])
  for k, v in self.entries {
    copy[k] = v
  }
  copy
}

///|
pub impl Env for MapEnv with fn cwd(self) {
  self.dir
}

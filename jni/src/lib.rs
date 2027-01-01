//! Native entry points for com.frostwire.android.core.IceBridgeNative.
mod handles;

use icebridge::{
    control::tokens::Tokens,
    embedded::{Options, Relay},
    identity_file::load_identity,
    registry::Role,
};
use jni::{
    jni_str,
    objects::{JClass, JString},
    strings::JNIString,
    Env, EnvUnowned, Outcome,
};
use std::{
    error::Error,
    net::ToSocketAddrs,
    panic::{catch_unwind, AssertUnwindSafe},
};

/// `with_env` catches the operation. Guard JNI setup and exception reporting too.
fn native<'a, T: Default>(
    mut caller: EnvUnowned<'a>,
    run: impl FnOnce(&mut Env<'a>) -> Result<T, Box<dyn Error>>,
) -> T {
    catch_unwind(AssertUnwindSafe(|| {
        let reason = match caller.with_env(run).into_outcome() {
            Outcome::Ok(value) => return value,
            Outcome::Err(error) => error.to_string(),
            Outcome::Panic(_) => "native relay panicked".into(),
        };
        let _ = caller.with_env(|env| {
            env.throw_new(jni_str!("java/io/IOException"), JNIString::from(reason))
        });
        T::default()
    }))
    .unwrap_or_default()
}

/// Start a relay or throw IOException with the startup failure.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_frostwire_android_core_IceBridgeNative_start(
    caller: EnvUnowned,
    _: JClass,
    identity_file: JString,
    role: i32,
    host: JString,
    udp_port: i32,
    control_port: i32,
    auth_token: JString,
    shared: bool,
) -> i64 {
    native(caller, |env| {
        let role = match role {
            0 => Role::Client,
            1 => Role::Forwarder,
            2 => Role::Both,
            _ => return Err("invalid role (expected 0, 1 or 2)".into()),
        };
        let udp = u16::try_from(udp_port).map_err(|_| "invalid UDP port")?;
        let control_port = u16::try_from(control_port).map_err(|_| "invalid control port")?;
        let tokens = Tokens::in_memory();
        tokens.add_runtime_token(&auth_token.try_to_string(env)?)?;
        let host = host.try_to_string(env)?;
        let bind = (host.as_str(), udp)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve UDP host: {e}"))?
            .next()
            .ok_or("cannot resolve UDP host")?;
        let identity = load_identity(identity_file.try_to_string(env)?.as_ref())?;
        let relay = Relay::start(Options {
            identity,
            role,
            bind,
            control_port,
            tokens,
            shared,
        })?;
        Ok(handles::insert(relay)?)
    })
}

/// Return the UDP port or zero for an unknown handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_frostwire_android_core_IceBridgeNative_udpPort(
    caller: EnvUnowned,
    _: JClass,
    id: i64,
) -> i32 {
    native(caller, |_| Ok(handles::ask(id, Relay::udp_port).into()))
}

/// Return the loopback HTTP port or zero for an unknown handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_frostwire_android_core_IceBridgeNative_controlPort(
    caller: EnvUnowned,
    _: JClass,
    id: i64,
) -> i32 {
    native(caller, |_| Ok(handles::ask(id, Relay::control_port).into()))
}

/// Return the number of connections to other nodes or zero for an unknown handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_frostwire_android_core_IceBridgeNative_sessionCount(
    caller: EnvUnowned,
    _: JClass,
    id: i64,
) -> i32 {
    native(caller, |_| {
        Ok(i32::try_from(handles::ask(id, Relay::sessions)).unwrap_or(i32::MAX))
    })
}

/// Release a live handle and wait for its relay to stop.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_frostwire_android_core_IceBridgeNative_stop(
    caller: EnvUnowned,
    _: JClass,
    id: i64,
) {
    native(caller, |_| {
        handles::stop(id);
        Ok(())
    })
}

/// Return the linked relay version.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_frostwire_android_core_IceBridgeNative_version<'a>(
    caller: EnvUnowned<'a>,
    _: JClass,
) -> JString<'a> {
    native(caller, |env| Ok(env.new_string(icebridge::VERSION)?))
}

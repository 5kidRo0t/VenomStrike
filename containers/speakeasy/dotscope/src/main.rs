// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded managed entry-point emulation; no native execution or file extraction.
use dotscope::{CilObject, emulation::{EmValue, EmulationOutcome, ProcessBuilder,
    TraceEvent, TraceListener, TracingConfig, UnknownMethodBehavior},
    metadata::{token::Token, signatures::TypeSignature, typesystem::CilFlavor}};
use serde_json::{json, Value};
use sha2::{Sha256, Digest};
use std::{collections::BTreeMap, sync::{Arc, Mutex}};

#[derive(Default)]
struct Observations {
    calls: u64,
    stubs: u64,
    exceptions: u64,
    hooks: BTreeMap<String,u64>,
}
struct Listener(Arc<Mutex<Observations>>);
impl TraceListener for Listener {
    fn on_event(&self, ev: &TraceEvent) {
        if let Ok(mut obs) = self.0.lock() {
            match ev {
                TraceEvent::MethodCall { .. } => obs.calls += 1,
                TraceEvent::HookInvoke { hook_name, .. } => {
                    obs.stubs += 1;
                    let name: String = hook_name.chars().take(200).collect();
                    if obs.hooks.len() < 128 || obs.hooks.contains_key(&name) {
                        *obs.hooks.entry(name).or_default() += 1;
                    }
                }
                TraceEvent::ExceptionThrow { .. } => obs.exceptions += 1,
                _ => {}
            }
        }
    }
}

fn base(status: &str, reason: &str) -> Value {
    json!({"status":status,"reason":reason.chars().take(800).collect::<String>(),
        "instructions":0,"method_calls":0,"stub_calls":0,"exceptions":0,"hooks":{},
        "file_operations":0,"assembly_loads":0,"return_i32":null,"entry_token":null})
}
fn emulate(path: &str) -> Result<Value,Box<dyn std::error::Error>> {
    let asm = CilObject::from_path(path)?;
    let entry = asm.cor20header().entry_point_token;
    if entry >> 24 != 6 {
        return Ok(base("unsupported","No managed MethodDef entry point (DLL or native entry point)."));
    }
    let token = Token::new(entry);
    let args_kind = {
        let method = asm.methods().get(&token).ok_or("Entry-point method not present")?;
        let sig = &method.value().signature;
        if sig.has_this || sig.param_count_generic != 0 {
            return Ok(base("unsupported","Instance or generic entry point."));
        }
        match sig.params.as_slice() {
            [] => 0,
            [param] if !param.by_ref && matches!(&param.base, TypeSignature::SzArray(inner) if matches!(inner.base.as_ref(), TypeSignature::String)) => 1,
            _ => return Ok(base("unsupported","Unsupported entry-point signature.")),
        }
    };
    let trace = TracingConfig { trace_calls:true, trace_stubs:true, trace_exceptions:true,
        trace_instructions:false, trace_stack_values:false, ..Default::default() };
    let observations = Arc::new(Mutex::new(Observations::default()));
    let process = ProcessBuilder::new().assembly(asm)
        .with_max_instructions(2_000_000).with_max_call_depth(128)
        .with_max_heap_bytes(128*1024*1024).with_timeout_ms(30_000)
        .with_tracing(trace).with_trace_listener(Box::new(Listener(observations.clone())))
        .capture_file_operations().capture_assemblies().build()?;
    // Unknown APIs are not silently replaced with success values.
    process.set_default_behavior(UnknownMethodBehavior::Emulate)?;
    let args = if args_kind == 1 {
        vec![EmValue::ObjectRef(process.address_space().managed_heap().alloc_array(CilFlavor::String,0)?)]
    } else { vec![] };
    let outcome = process.execute_method(token,args);
    let obs = observations.lock().map_err(|_| "Trace listener poisoned")?;
    let (status, reason, instructions, result) = match outcome {
        Ok(ref o) => {
            let count = o.instructions_executed().max(process.instruction_count());
            let ret = match o.return_value() { Some(EmValue::I32(v)) => Some(*v), _ => None };
            let (s,r) = match o {
                EmulationOutcome::Completed{..} => ("reported","Managed entry point returned.".to_string()),
                EmulationOutcome::LimitReached{..} => ("partial","Emulation limit reached.".to_string()),
                EmulationOutcome::UnhandledException{..} => ("partial","Unhandled managed exception.".to_string()),
                _ => ("partial","Entry point did not complete.".to_string()),
            };
            (s,r,count,ret)
        },
        Err(e) => ("partial",format!("Managed execution stopped: {e}"),process.instruction_count(),None)
    };
    // Report bounded event counts and hook names only. Never write sample-produced
    // executables, buffers, or other artifacts outside the emulator.
    Ok(json!({"status":status,"reason":reason.chars().take(800).collect::<String>(),
        "entry_token":entry,"instructions":instructions,"method_calls":obs.calls,
        "stub_calls":obs.stubs,"exceptions":obs.exceptions,"hooks":obs.hooks,
        "file_operations":process.captured_file_operations().len(),
        "assembly_loads":process.captured_assemblies().len(),"return_i32":result}))
}
fn main() -> Result<(),Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("Missing input")?;
    let hash: String = Sha256::digest(std::fs::read(&path)?).iter().map(|b| format!("{b:02x}")).collect();
    let details = emulate(&path).unwrap_or_else(|e| base("failed",&format!("{e}")));
    println!("{}",json!({"schema":1,"tool":"dotscope","version":"0.9.1",
        "sha256":hash,"details":details}));
    Ok(())
}

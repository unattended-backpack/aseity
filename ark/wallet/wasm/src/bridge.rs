//! The core's node and store, served by JavaScript: the node's transport is the background's `fetch`, and the pending
//! record lives in the extension's storage. Each is an object of async functions the background passes in.
//!
//!   host:  { post(body: string): Promise<[number, string]>, sleep(seconds: number): Promise<void> }
//!   store: { get(key: string): Promise<string | null>, set(key: string, value: string | null): Promise<void> }
//!
//! The store holds `records`, the pending record; `hint`, where the search for the head starts; and `plans`, what each
//! recorded transaction is, kept before it is sent, so that the holder can sign it again even when the node's answer
//! to the send was lost.

use js_sys::{Array, Function, Promise, Reflect};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use ark_core::Result;
use ark_core::chain::{Record, Store};
use ark_core::eth::{Hash, hex};
use ark_core::node::Host;
use ark_core::relay::Plan;

use crate::json::{parse, plan_json, record_json, record_of};

fn method(object: &JsValue, name: &str) -> Result<Function> {
    Reflect::get(object, &JsValue::from_str(name))
        .ok()
        .and_then(|f| f.dyn_into::<Function>().ok())
        .ok_or_else(|| format!("the background gave no {name}()"))
}

fn reason(error: JsValue) -> String {
    error.as_string().or_else(|| js_sys::Error::from(error).message().as_string()).unwrap_or_else(|| "an error".into())
}

async fn call(function: &Function, this: &JsValue, arguments: &[JsValue]) -> Result<JsValue> {
    let array: Array = arguments.iter().collect();
    let promise = function.apply(this, &array).map_err(reason)?;
    JsFuture::from(Promise::resolve(&promise)).await.map_err(reason)
}

pub struct JsHost {
    this: JsValue,
    post: Function,
    sleep: Function,
}

impl JsHost {
    pub fn new(host: JsValue) -> Result<JsHost> {
        Ok(JsHost { post: method(&host, "post")?, sleep: method(&host, "sleep")?, this: host })
    }
}

impl Host for JsHost {
    async fn post(&self, body: String) -> std::result::Result<(u16, String), String> {
        let answer = call(&self.post, &self.this, &[JsValue::from_str(&body)]).await?;
        let array: Array = answer.dyn_into().map_err(|_| "post() did not answer [status, text]".to_string())?;
        let status = array.get(0).as_f64().ok_or("post() gave no status")?;
        let text = array.get(1).as_string().ok_or("post() gave no text")?;
        Ok((status as u16, text))
    }

    async fn sleep(&self, seconds: u64) {
        let _ = call(&self.sleep, &self.this, &[JsValue::from_f64(seconds as f64)]).await;
    }

    fn now(&self) -> u64 {
        (js_sys::Date::now() / 1000.0) as u64
    }

    fn label(&self) -> &str {
        "the node"
    }
}

pub struct JsStore {
    this: JsValue,
    get: Function,
    set: Function,
}

impl JsStore {
    pub fn new(store: JsValue) -> Result<JsStore> {
        Ok(JsStore { get: method(&store, "get")?, set: method(&store, "set")?, this: store })
    }

    async fn read(&self, key: &str) -> Result<Option<String>> {
        Ok(call(&self.get, &self.this, &[JsValue::from_str(key)]).await?.as_string())
    }

    async fn write(&self, key: &str, value: Option<String>) -> Result<()> {
        let value = value.map(|v| JsValue::from_str(&v)).unwrap_or(JsValue::NULL);
        call(&self.set, &self.this, &[JsValue::from_str(key), value]).await.map(|_| ())
    }
}

impl JsStore {
    /// The plans kept beside the record: `{ hash: plan }`.
    async fn plans(&self) -> Result<serde_json::Map<String, serde_json::Value>> {
        let Some(text) = self.read("plans").await? else { return Ok(serde_json::Map::new()) };
        match parse(&text, "the kept plans")? {
            serde_json::Value::Object(map) => Ok(map),
            _ => Err("the kept plans are not an object".into()),
        }
    }
}

impl Store for JsStore {
    async fn records(&self) -> Result<Vec<Record>> {
        let Some(text) = self.read("records").await? else { return Ok(Vec::new()) };
        parse(&text, "the pending record")?.as_array().ok_or("the pending record is not a list")?.iter().map(record_of).collect()
    }

    /// Writes the record; the plans kept beside it are pruned to the transactions still recorded.
    async fn set_records(&self, records: &[Record]) -> Result<()> {
        let value = (!records.is_empty())
            .then(|| serde_json::Value::Array(records.iter().map(record_json).collect()).to_string());
        self.write("records", value).await?;
        let mut plans = self.plans().await?;
        plans.retain(|hash, _| records.iter().any(|r| hex(&r.hash) == *hash));
        self.write("plans", (!plans.is_empty()).then(|| serde_json::Value::Object(plans).to_string())).await
    }

    async fn keep_plan(&self, hash: &Hash, plan: &Plan) -> Result<()> {
        let mut plans = self.plans().await?;
        plans.insert(hex(hash), plan_json(plan));
        self.write("plans", Some(serde_json::Value::Object(plans).to_string())).await
    }

    async fn hint(&self) -> Result<u64> {
        Ok(self.read("hint").await?.and_then(|t| t.parse().ok()).unwrap_or(0))
    }

    async fn set_hint(&self, index: u64) -> Result<()> {
        self.write("hint", Some(index.to_string())).await
    }

    fn describe(&self) -> String {
        "Ark's pending record".into()
    }
}

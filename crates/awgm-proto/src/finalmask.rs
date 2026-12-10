use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct XrayRange {
    pub from: i32,
    pub to: i32,
}

impl XrayRange {
    fn from_value(v: &Value) -> Result<Self, String> {
        let (from, to) = match v {
            Value::String(s) => {
                let int = |p: &str| {
                    p.parse::<i32>()
                        .map_err(|e| format!("invalid range {s:?}: {e}"))
                };
                let parts: Vec<&str> = s.split('-').collect();
                if parts.len() == 2 {
                    (int(parts[0])?, int(parts[1])?)
                } else {
                    let f = int(parts[0])?;
                    (f, f)
                }
            }
            Value::Number(_) => {
                let f = i32::deserialize(v).map_err(|e| e.to_string())?;
                (f, f)
            }
            Value::Object(_) => {
                #[derive(Deserialize)]
                struct Obj {
                    #[serde(default)]
                    from: i32,
                    #[serde(default)]
                    to: i32,
                }
                let o = Obj::deserialize(v).map_err(|e| e.to_string())?;
                (o.from, o.to)
            }
            other => return Err(format!("invalid range {other}")),
        };
        if from > to {
            return Err("invalid range".into());
        }
        Ok(Self { from, to })
    }
}

impl<'de> Deserialize<'de> for XrayRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FragmentMask {
    pub packets: String,
    pub length: XrayRange,
    pub delay: XrayRange,
    pub lengths: Vec<XrayRange>,
    pub delays: Vec<XrayRange>,
    pub max_split: XrayRange,
}

impl FragmentMask {
    pub fn packets_range(&self) -> Result<(i64, i64), String> {
        match self.packets.to_lowercase().as_str() {
            "tlshello" => return Ok((0, 1)),
            "" => return Ok((0, 0)),
            _ => {}
        }
        let r = XrayRange::from_value(&Value::String(self.packets.clone()))
            .map_err(|e| format!("invalid packets: {e}"))?;
        if r.from <= 0 {
            return Err("packets: from can't be 0".into());
        }
        Ok((r.from.into(), r.to.into()))
    }

    pub fn length_ranges(&self) -> Vec<XrayRange> {
        if self.lengths.is_empty() {
            vec![self.length]
        } else {
            self.lengths.clone()
        }
    }

    pub fn delay_ranges(&self) -> Vec<XrayRange> {
        if self.delays.is_empty() {
            vec![self.delay]
        } else {
            self.delays.clone()
        }
    }

    fn validate(&self) -> Result<(), String> {
        self.packets_range()
            .map_err(|e| format!("finalmask fragment: {e}"))?;
        let lengths = self.length_ranges();
        if lengths.iter().any(|r| r.from < 0) {
            return Err("finalmask fragment: negative length".into());
        }
        if lengths.last().is_some_and(|r| r.from == 0) {
            return Err("finalmask fragment: last length min can't be 0".into());
        }
        if self.delay_ranges().iter().any(|r| r.from < 0) {
            return Err("finalmask fragment: negative delay".into());
        }
        if self.max_split.from < 0 {
            return Err("finalmask fragment: negative maxSplit".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawFinalMask")]
pub struct FinalMask {
    #[serde(rename = "type")]
    pub mask_type: String,
    pub settings: FragmentMask,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinalMask {
    #[serde(rename = "type", default)]
    mask_type: String,
    #[serde(default)]
    settings: Option<Value>,
}

impl TryFrom<RawFinalMask> for FinalMask {
    type Error = String;

    fn try_from(raw: RawFinalMask) -> Result<Self, String> {
        let mask_type = raw.mask_type.to_lowercase();
        match mask_type.as_str() {
            "fragment" => {}
            "" => return Err("finalmask: missing mask type".into()),
            _ => {
                return Err(format!(
                    "finalmask: mask {:?} is not supported",
                    raw.mask_type
                ));
            }
        }
        let settings = match raw.settings {
            None | Some(Value::Null) => FragmentMask::default(),
            Some(v) => {
                FragmentMask::deserialize(v).map_err(|e| format!("finalmask fragment: {e}"))?
            }
        };
        settings.validate()?;
        Ok(Self {
            mask_type,
            settings,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawFinalMaskConfig")]
pub struct FinalMaskConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tcp: Vec<FinalMask>,
    #[serde(rename = "quicParams", skip_serializing_if = "Option::is_none")]
    pub quic_params: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinalMaskConfig {
    #[serde(default)]
    tcp: Option<Vec<FinalMask>>,
    #[serde(default)]
    udp: Option<Vec<FinalMask>>,
    #[serde(default, rename = "quicParams")]
    quic_params: Option<Value>,
}

impl TryFrom<RawFinalMaskConfig> for FinalMaskConfig {
    type Error = String;

    fn try_from(raw: RawFinalMaskConfig) -> Result<Self, String> {
        if raw.udp.is_some_and(|u| !u.is_empty()) {
            return Err("finalmask: udp masks are not supported".into());
        }
        Ok(Self {
            tcp: raw.tcp.unwrap_or_default(),
            quic_params: raw.quic_params,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fm(v: Value) -> Result<FinalMaskConfig, String> {
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    fn frag(settings: Value) -> Result<FragmentMask, String> {
        fm(serde_json::json!({"tcp": [{"type": "fragment", "settings": settings}]}))
            .map(|c| c.tcp[0].settings.clone())
    }

    fn range(v: Value) -> Result<XrayRange, String> {
        XrayRange::from_value(&v)
    }

    #[test]
    fn range_accepts_number_dash_string_single_string_and_object() {
        assert_eq!(
            range(serde_json::json!(7)),
            Ok(XrayRange { from: 7, to: 7 })
        );
        assert_eq!(
            range(serde_json::json!("10-20")),
            Ok(XrayRange { from: 10, to: 20 })
        );
        assert_eq!(
            range(serde_json::json!("5")),
            Ok(XrayRange { from: 5, to: 5 })
        );
        assert_eq!(
            range(serde_json::json!({"from": 3, "to": 9, "x": 1})),
            Ok(XrayRange { from: 3, to: 9 })
        );
        assert_eq!(
            range(serde_json::json!({"to": 4})),
            Ok(XrayRange { from: 0, to: 4 })
        );
    }

    #[test]
    fn range_with_three_dash_parts_keeps_only_the_first_number() {
        assert_eq!(
            range(serde_json::json!("1-2-3")),
            Ok(XrayRange { from: 1, to: 1 })
        );
    }

    #[test]
    fn range_rejects_reversed_fractional_and_garbage() {
        assert_eq!(
            range(serde_json::json!("20-10")),
            Err("invalid range".into())
        );
        assert!(range(serde_json::json!(1.5)).is_err());
        assert!(range(serde_json::json!("a-b")).is_err());
        assert!(range(serde_json::json!("-5")).is_err());
        assert!(range(serde_json::json!(true)).is_err());
        assert!(range(serde_json::json!(3_000_000_000u64)).is_err());
    }

    #[test]
    fn fragment_mask_reads_xray_field_names_and_ignores_unknown_settings() {
        let f = frag(serde_json::json!({
            "packets": "tlshello", "length": "10-20", "delay": 5,
            "lengths": ["1-2", 3], "delays": [{"from": 1, "to": 2}], "maxSplit": "2-4",
            "futureKnob": true
        }))
        .unwrap();
        assert_eq!(f.packets, "tlshello");
        assert_eq!(f.length, XrayRange { from: 10, to: 20 });
        assert_eq!(f.delay, XrayRange { from: 5, to: 5 });
        assert_eq!(
            f.length_ranges(),
            vec![XrayRange { from: 1, to: 2 }, XrayRange { from: 3, to: 3 }]
        );
        assert_eq!(f.delay_ranges(), vec![XrayRange { from: 1, to: 2 }]);
        assert_eq!(f.max_split, XrayRange { from: 2, to: 4 });
    }

    #[test]
    fn length_and_delay_lists_fall_back_to_the_single_value() {
        let f = frag(serde_json::json!({"length": 9, "delay": "1-3"})).unwrap();
        assert_eq!(f.length_ranges(), vec![XrayRange { from: 9, to: 9 }]);
        assert_eq!(f.delay_ranges(), vec![XrayRange { from: 1, to: 3 }]);
    }

    #[test]
    fn packets_maps_tlshello_empty_and_ranges() {
        let p = |s: &str| {
            FragmentMask {
                packets: s.into(),
                ..Default::default()
            }
            .packets_range()
        };
        assert_eq!(p("TLSHello"), Ok((0, 1)));
        assert_eq!(p(""), Ok((0, 0)));
        assert_eq!(p("2-4"), Ok((2, 4)));
        assert_eq!(p("3"), Ok((3, 3)));
        assert_eq!(p("0-2"), Err("packets: from can't be 0".into()));
        assert!(p("x").unwrap_err().starts_with("invalid packets: "));
    }

    #[test]
    fn mask_type_is_case_insensitive_and_settings_may_be_absent_only_if_valid() {
        let c = fm(serde_json::json!({"tcp": [{"type": "Fragment", "settings": {"length": 4}}]}))
            .unwrap();
        assert_eq!(c.tcp[0].mask_type, "fragment");
        let e = fm(serde_json::json!({"tcp": [{"type": "fragment"}]})).unwrap_err();
        assert!(
            e.contains("finalmask fragment: last length min can't be 0"),
            "{e}"
        );
    }

    #[test]
    fn fragment_validation_matches_reference_messages() {
        let err = |s: Value| frag(s).unwrap_err();
        assert!(
            err(serde_json::json!({"length": 5, "packets": "0-1"}))
                .contains("finalmask fragment: packets: from can't be 0")
        );
        assert!(
            err(serde_json::json!({"lengths": [-1, 5]}))
                .contains("finalmask fragment: negative length")
        );
        assert!(
            err(serde_json::json!({"lengths": [5, "0-3"]}))
                .contains("finalmask fragment: last length min can't be 0")
        );
        assert!(
            err(serde_json::json!({"length": 5, "delays": [1, -2]}))
                .contains("finalmask fragment: negative delay")
        );
        assert!(
            err(serde_json::json!({"length": 5, "maxSplit": -1}))
                .contains("finalmask fragment: negative maxSplit")
        );
        assert!(frag(serde_json::json!({"lengths": ["0-3", 5]})).is_ok());
    }

    #[test]
    fn unsupported_and_missing_mask_types_are_rejected() {
        let e = fm(serde_json::json!({"tcp": [{"type": "header-custom", "settings": {}}]}))
            .unwrap_err();
        assert!(
            e.contains("finalmask: mask \"header-custom\" is not supported"),
            "{e}"
        );
        let e = fm(serde_json::json!({"tcp": [{"settings": {"length": 3}}]})).unwrap_err();
        assert!(e.contains("finalmask: missing mask type"), "{e}");
    }

    #[test]
    fn unknown_keys_in_finalmask_and_mask_objects_are_rejected() {
        assert!(fm(serde_json::json!({"tcp": [], "bogus": 1})).is_err());
        assert!(fm(serde_json::json!({"tcp": [{"type": "fragment", "settings": {"length": 3}, "x": 1}]})).is_err());
    }

    #[test]
    fn udp_masks_are_rejected_but_quic_params_are_kept_opaque() {
        let e = fm(serde_json::json!({"udp": [{"type": "fragment", "settings": {"length": 3}}]}))
            .unwrap_err();
        assert!(e.contains("finalmask: udp masks are not supported"), "{e}");
        assert!(fm(serde_json::json!({"udp": []})).is_ok());
        let c = fm(serde_json::json!({"quicParams": {"anything": [1, 2]}})).unwrap();
        assert_eq!(c.quic_params, Some(serde_json::json!({"anything": [1, 2]})));
        assert!(c.tcp.is_empty());
    }
}

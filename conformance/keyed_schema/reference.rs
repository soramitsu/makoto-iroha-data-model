//! Produce deployment-bundle and keyed directory vectors from the stock Iroha resolver.
use iroha_data_model::{
    runtime::{
        definition::{
            BindingV1, CompletionClosureV1, DefinitionDescriptorV1, DefinitionId, ProjectionV1,
            RestrictionEntryV1, RestrictionV1, RootSelectionV1, SchemaV1, StorageDescriptorV1,
            StorageShapeV1,
        },
        keyed_state::profile_id,
    },
    sumeragi_finality::SelectedStateSchemaV1,
};
use std::{collections::BTreeMap, env, fs, io::Write, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args_os().nth(1).unwrap();
    let root = Path::new(&path);
    if let Some(pin) = env::args_os().nth(2) {
        let bundle = fs::read(root)?;
        let digest: [u8; 32] = fs::read(pin)?
            .try_into()
            .map_err(|_| "invalid pin length")?;
        let directory = SelectedStateSchemaV1::from_bundle(&bundle, digest)?;
        std::io::stdout()
            .lock()
            .write_all(&directory.canonical_bytes())?;
        return Ok(());
    }
    let codec = SchemaV1::Codec("norito:u8@0.0.2".into());
    let mut entries = Vec::new();
    for (name, shape, initial, projection) in [
        (
            "a",
            StorageShapeV1::Table { key: codec.clone() },
            None,
            ProjectionV1::BareNorito,
        ),
        (
            "aa",
            StorageShapeV1::Cell,
            Some(vec![5; 49]),
            ProjectionV1::Semantic("semantic:model@0.0.2".into()),
        ),
        ("z", StorageShapeV1::Cell, None, ProjectionV1::BareNorito),
    ] {
        entries.push(DefinitionDescriptorV1::Storage(StorageDescriptorV1 {
            namespace: name.into(),
            shape,
            value: codec.clone(),
            initial,
            invariants: [19; 32],
            projection,
        }));
    }
    let defs: BTreeMap<_, _> = entries
        .iter()
        .map(|d| (d.id().unwrap(), d.clone()))
        .collect();
    let ids: Vec<_> = defs.keys().copied().collect();
    let selection = RootSelectionV1 {
        kernel: DefinitionId([1; 32]),
        commitment_profile: profile_id(),
        services_profile: DefinitionId([2; 32]),
        installed_storage: ids.clone(),
        active: ids.clone(),
        bindings: vec![BindingV1 {
            wire_id: "wire α".into(),
            interface: ids[0],
            implementation: ids[1],
        }],
        restrictions: vec![RestrictionEntryV1 {
            definition: ids[0],
            restriction: RestrictionV1::CompletionOnly(7),
        }],
        completion_closures: vec![CompletionClosureV1 {
            obligation: [69; 32],
            definitions: ids.clone(),
        }],
    };
    let schema = SelectedStateSchemaV1::from_selection(&selection, &defs)?;
    fs::write(root.join("example-directory"), schema.canonical_bytes())?;
    fs::write(root.join("example-pin"), schema.digest())?;
    fs::write(
        root.join("descriptor.nrt"),
        norito::encode_canonical(&entries[1])?,
    )?;
    fs::write(root.join("descriptor.id"), entries[1].id()?.0)?;
    for i in 0..entries.len() {
        entries.rotate_left(1);
        let bundle = norito::encode_canonical(&(selection.clone(), entries.clone()))?;
        assert_eq!(
            SelectedStateSchemaV1::from_bundle(&bundle, schema.digest())?.canonical_bytes(),
            schema.canonical_bytes()
        );
        fs::write(root.join(format!("valid-{i}")), bundle)?;
    }
    let empty = RootSelectionV1 {
        installed_storage: vec![],
        ..selection.clone()
    };
    let empty_schema = SelectedStateSchemaV1::from_selection(&empty, &BTreeMap::new())?;
    let empty_bundle = norito::encode_canonical(&(empty, Vec::<DefinitionDescriptorV1>::new()))?;
    assert_eq!(
        SelectedStateSchemaV1::from_bundle(&empty_bundle, empty_schema.digest())?.canonical_bytes(),
        empty_schema.canonical_bytes()
    );
    fs::write(root.join("empty-bundle"), empty_bundle)?;
    fs::write(root.join("empty-pin"), empty_schema.digest())?;
    fs::write(root.join("empty-directory"), empty_schema.canonical_bytes())?;
    for (i, size) in [1usize, 32_768, 65_536].into_iter().enumerate() {
        let mut values = entries.clone();
        let DefinitionDescriptorV1::Storage(cell) = &mut values[1] else {
            unreachable!()
        };
        cell.initial = Some(vec![7; size]);
        let ids = values
            .iter()
            .map(DefinitionDescriptorV1::id)
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        let cut = RootSelectionV1 {
            installed_storage: ids.into_iter().collect(),
            ..selection.clone()
        };
        let frame = norito::encode_canonical(&(cut, values))?;
        assert_eq!(
            SelectedStateSchemaV1::from_bundle(&frame, schema.digest())?.canonical_bytes(),
            schema.canonical_bytes()
        );
        fs::write(root.join(format!("valid-cell-{i}")), frame)?;
    }
    let duplicate = {
        let mut values = entries.clone();
        let DefinitionDescriptorV1::Storage(cell) = &mut values[1] else {
            unreachable!()
        };
        cell.namespace = "a".into();
        let mut ids: Vec<_> = values
            .iter()
            .map(DefinitionDescriptorV1::id)
            .collect::<Result<_, _>>()?;
        ids.sort();
        let cut = RootSelectionV1 {
            installed_storage: ids,
            ..selection.clone()
        };
        norito::encode_canonical(&(cut, values))?
    };
    assert!(SelectedStateSchemaV1::from_bundle(&duplicate, schema.digest()).is_err());
    fs::write(root.join("invalid-duplicate-namespace"), duplicate)?;
    for i in 0..9 {
        let mut sel = selection.clone();
        let mut d = entries.clone();
        match i {
            0 => sel.installed_storage.swap(0, 1),
            1 => d[0] = d[1].clone(),
            2 => {
                sel.commitment_profile = DefinitionId([1; 32]);
            }
            3 => {
                d.pop();
            }
            4 => {
                if let DefinitionDescriptorV1::Storage(s) = &mut d[0] {
                    s.invariants[0] ^= 1;
                }
            }
            5 => {
                if let DefinitionDescriptorV1::Storage(s) = &mut d[0] {
                    s.initial = Some(vec![3]);
                }
            }
            6 => {
                if let DefinitionDescriptorV1::Storage(s) = &mut d[1] {
                    s.initial = Some(vec![]);
                }
            }
            7 => {
                if let DefinitionDescriptorV1::Storage(s) = &mut d[1] {
                    s.initial = Some(vec![3; 65_537]);
                }
            }
            _ => {
                if let DefinitionDescriptorV1::Storage(s) = &mut d[1] {
                    s.projection = ProjectionV1::Semantic(" bad".into());
                }
            }
        }
        let bundle = norito::encode_canonical(&(sel, d))?;
        assert!(SelectedStateSchemaV1::from_bundle(&bundle, schema.digest()).is_err());
        fs::write(root.join(format!("invalid-{i}")), bundle)?;
    }
    Ok(())
}

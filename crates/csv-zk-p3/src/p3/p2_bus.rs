//! Shared `Poseidon2KoalaBear<16>` LogUp Bus Chip (`"cmyk_p2_perm"`).
//!
//! Wraps `p3_poseidon2_air::Poseidon2Air` (`WIDTH = 16`, `SBOX_DEGREE = 3`,
//! `HALF_FULL_ROUNDS = 4`, `PARTIAL_ROUNDS = 20`) with a `mult` column so
//! `SpendImt4Air`, `SpendBindingAir`, and `SpendCustodyAir` can prove genuine
//! Poseidon2 permutations over the `"cmyk_p2_perm"` LogUp bus.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, RowWindow, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::{
    KoalaBearInternalLayerParameters, KoalaBearParameters, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use p3_monty_31::GenericPoseidon2LinearLayersMonty31;
use p3_poseidon2_air::{generate_trace_rows, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};

use super::Val;

pub type KbLinearLayers =
    GenericPoseidon2LinearLayersMonty31<KoalaBearParameters, KoalaBearInternalLayerParameters>;
pub type KbPoseidon2Air = Poseidon2Air<Val, KbLinearLayers, 16, 3, 0, 4, 20>;
pub type KbPoseidon2Cols<T> = Poseidon2Cols<T, 16, 3, 0, 4, 20>;

pub const P2_AIR_COLS: usize = num_cols::<16, 3, 0, 4, 20>(); // 164 columns
pub const P2_BUS_COLS: usize = P2_AIR_COLS + 1; // + mult column

pub fn make_kb_poseidon2_constants() -> RoundConstants<Val, 16, 4, 20> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_16_INTERNAL,
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

pub fn make_kb_poseidon2_air() -> KbPoseidon2Air {
    Poseidon2Air::new(make_kb_poseidon2_constants())
}

#[derive(Clone)]
pub struct Poseidon2BusChip;

/// View adapter exposing only the first `P2_AIR_COLS` columns of `main` to `Poseidon2Air`.
struct SliceMainBuilder<'a, AB: AirBuilder> {
    inner: &'a mut AB,
    window: RowWindow<'a, AB::Var>,
}

impl<'a, AB: AirBuilder> AirBuilder for SliceMainBuilder<'a, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = RowWindow<'a, AB::Var>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        self.window
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.inner.preprocessed()
    }

    fn is_first_row(&self) -> Self::Expr {
        self.inner.is_first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.inner.is_last_row()
    }
    fn is_transition(&self) -> Self::Expr {
        self.inner.is_transition()
    }
    fn is_transition_window(&self, size: usize) -> Self::Expr {
        self.inner.is_transition_window(size)
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.inner.assert_zero(x);
    }
    fn public_values(&self) -> &[Self::PublicVar] {
        &[]
    }
}

impl<F> BaseAir<F> for Poseidon2BusChip {
    fn width(&self) -> usize {
        P2_BUS_COLS
    }
    fn num_public_values(&self) -> usize {
        0
    }
}

impl<AB: AirBuilder<F = Val> + PermutationAirBuilder + InteractionBuilder> Air<AB>
    for Poseidon2BusChip
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let (cur_slice, next_slice) = {
            let main = builder.main();
            (
                main.current_slice()[..P2_AIR_COLS].to_vec(),
                main.next_slice()[..P2_AIR_COLS].to_vec(),
            )
        };
        let window = RowWindow::from_two_rows(&cur_slice, &next_slice);

        let air = make_kb_poseidon2_air();
        {
            let mut sub = SliceMainBuilder {
                inner: builder,
                window,
            };
            air.eval(&mut sub);
        }

        let main = builder.main();
        let row = main.current_slice();
        let mult = row[P2_AIR_COLS];
        let cols: &KbPoseidon2Cols<AB::Var> = row[..P2_AIR_COLS].borrow();
        let out_state = &cols.ending_full_rounds[3].post;

        let mut bus_fields: Vec<AB::Expr> = Vec::with_capacity(32);
        for &x in &cols.inputs {
            bus_fields.push(x.into());
        }
        for &y in out_state {
            bus_fields.push(y.into());
        }
        builder.assert_bool(mult);
        builder.push_interaction("cmyk_p2_perm", bus_fields, Count::bounded(mult.into(), 2));
    }
}

/// Builds a `Poseidon2BusChip` trace of `num_rows` (power of 2) for the given
/// `(input_state_16, multiplicity)` pairs, padding unused rows with `mult = 0`.
pub fn build_p2_bus_trace(
    calls: Vec<([Val; 16], Val)>,
    num_rows: usize,
) -> Result<RowMajorMatrix<Val>, &'static str> {
    if calls.len() > num_rows || !num_rows.is_power_of_two() {
        return Err("Poseidon2BusChip calls exceed power-of-2 num_rows");
    }
    let mut inputs = Vec::with_capacity(num_rows);
    let mut mults = Vec::with_capacity(num_rows);
    for (inp, m) in calls {
        inputs.push(inp);
        mults.push(m);
    }
    while inputs.len() < num_rows {
        inputs.push([Val::ZERO; 16]);
        mults.push(Val::ZERO);
    }
    let constants = make_kb_poseidon2_constants();
    let p2_mat = generate_trace_rows::<Val, KbLinearLayers, 16, 3, 0, 4, 20>(inputs, &constants, 0);

    let mut out = Vec::with_capacity(num_rows * P2_BUS_COLS);
    for r in 0..num_rows {
        let src_off = r * P2_AIR_COLS;
        out.extend_from_slice(&p2_mat.values[src_off..src_off + P2_AIR_COLS]);
        out.push(mults[r]);
    }
    Ok(RowMajorMatrix::new(out, P2_BUS_COLS))
}

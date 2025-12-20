"""
Complete guide to convert Keras LSTM model to C++ for inference.
Multiple approaches: TensorFlow Lite, ONNX, and pure C++ implementation.
"""

import numpy as np
import tensorflow as tf
from tensorflow import keras
import json
import struct


# ===========================
# Approach 1: TensorFlow Lite (Recommended for embedded systems)
# ===========================

def export_to_tflite(model, output_path='model.tflite', quantize=False):
    """
    Export Keras model to TensorFlow Lite format.
    Best for: Embedded systems, mobile devices, edge computing
    """
    print("="*60)
    print("APPROACH 1: TensorFlow Lite Export")
    print("="*60)
    
    try:
        # Convert to TFLite
        converter = tf.lite.TFLiteConverter.from_keras_model(model)
        
        # Enable Select TF ops for LSTM support (required for dynamic LSTM)
        converter.target_spec.supported_ops = [
            tf.lite.OpsSet.TFLITE_BUILTINS,
            tf.lite.OpsSet.SELECT_TF_OPS
        ]
        converter._experimental_lower_tensor_list_ops = False
        
        if quantize:
            # Quantize for smaller model size and faster inference
            converter.optimizations = [tf.lite.Optimize.DEFAULT]
            print("+ Quantization enabled (smaller model, faster inference)")
        
        tflite_model = converter.convert()
        
        # Save the model
        with open(output_path, 'wb') as f:
            f.write(tflite_model)
        
        file_size = len(tflite_model) / (1024 * 1024)
        print(f"+ Model saved to: {output_path}")
        print(f"+ Model size: {file_size:.2f} MB")
        print(f"+ Note: Uses SELECT_TF_OPS for LSTM support")
        print(f"\nC++ Usage:")
        print(f"  1. Include TensorFlow Lite C++ library with Flex delegate")
        print(f"  2. Load model with: tflite::FlatBufferModel::BuildFromFile('{output_path}')")
        print(f"  3. Run inference with TFLite interpreter")
        
        return output_path
        
    except Exception as e:
        print(f"- TFLite export failed: {e}")
        return None


# ===========================
# Approach 2: ONNX (Best for cross-platform)
# ===========================

def export_to_onnx(model, output_path='model.onnx', opset=12):
    """
    Export to ONNX format for broader C++ library support.
    Best for: Cross-platform deployment, optimized inference
    
    Requires: pip install tf2onnx
    """
    print("\n" + "="*60)
    print("APPROACH 2: ONNX Export")
    print("="*60)
    
    try:
        import tf2onnx
        
        # Convert to ONNX
        spec = (tf.TensorSpec(model.input_shape, tf.float32, name="input"),)
        output_path, _ = tf2onnx.convert.from_keras(
            model, 
            input_signature=spec, 
            opset=opset,
            output_path=output_path
        )
        
        print(f"+ Model saved to: {output_path}")
        
        return output_path
        
    except ImportError:
        print("- tf2onnx not installed. Install with: pip install tf2onnx")
        return None


# ===========================
# Approach 3: Extract weights for pure C++ implementation
# ===========================

def export_weights_to_cpp_header(model, output_path='llmnr_lstm_model_weights.h'):
    """
    Export model weights as C++ header file for pure C++ implementation.
    Best for: Maximum control, no dependencies, understanding internals
    """
    print("\n" + "="*60)
    print("APPROACH 3: Pure C++ Implementation (Weight Export)")
    print("="*60)
    
    weights_data = {}
    
    for layer in model.layers:
        layer_name = layer.name
        layer_weights = layer.get_weights()
        
        if len(layer_weights) > 0:
            weights_data[layer_name] = {
                'type': layer.__class__.__name__,
                'weights': [w.tolist() for w in layer_weights],
                'shapes': [w.shape for w in layer_weights]
            }
            print(f"+ Extracted: {layer_name} ({layer.__class__.__name__})")
    
    # Save as JSON for easy parsing
    json_path = output_path.replace('.h', '.json')
    with open(json_path, 'w') as f:
        json.dump(weights_data, f, indent=2)
    
    print(f"\n+ Weights saved to: {json_path}")
    
    # Generate C++ header file
    generate_cpp_header(weights_data, output_path, model)
    
    return output_path


def generate_cpp_header(weights_data, output_path, model):
    """Generate C++ header file with weights and inference code."""
    
    with open(output_path, 'w') as f:
        f.write("#ifndef LSTM_WEIGHTS_H\n")
        f.write("#define LSTM_WEIGHTS_H\n\n")
        f.write("#include <vector>\n")
        f.write("#include <cmath>\n")
        f.write("#include <algorithm>\n\n")
        
        f.write("namespace LSTMModel {\n\n")
        
        # Write constants
        input_shape = model.input_shape
        f.write(f"const int INPUT_SIZE = {input_shape[-1]};\n")
        f.write(f"const int SEQUENCE_LENGTH = {input_shape[1] if input_shape[1] else 1};\n")
        
        # Get LSTM parameters
        for layer_name, data in weights_data.items():
            if 'lstm' in layer_name.lower():
                shapes = data['shapes']
                if len(shapes) >= 2:
                    f.write(f"const int LSTM_UNITS = {shapes[1][0] // 4};\n")  # LSTM has 4 gates
                    break
        
        f.write("\n// Layer weights will be loaded from JSON file at runtime\n")
        f.write("// to avoid huge header files\n\n")
        
        f.write("} // namespace LSTMModel\n\n")
        f.write("#endif // LSTM_WEIGHTS_H\n")
    
    print(f"+ C++ header saved to: {output_path}")
    
    # Generate inference implementation
    generate_cpp_implementation(model, output_path.replace('.h', '.cpp'))


def generate_cpp_implementation(model, output_path):
    """Generate C++ implementation with LSTM inference code."""
    
    with open(output_path, 'w') as f:
        f.write('#include "lstm_weights.h"\n')
        f.write('#include <iostream>\n')
        f.write('#include <fstream>\n')
        f.write('#include <vector>\n')
        f.write('#include <cmath>\n')
        f.write('#include "json.hpp"  // nlohmann/json for JSON parsing\n\n')
        
        f.write("using json = nlohmann::json;\n\n")
        
        f.write("""
// Matrix multiplication helper
std::vector<float> matmul(const std::vector<float>& input, 
                          const std::vector<std::vector<float>>& weights) {
    int rows = weights.size();
    int cols = weights[0].size();
    std::vector<float> output(cols, 0.0f);
    
    for (int j = 0; j < cols; j++) {
        for (int i = 0; i < rows; i++) {
            output[j] += input[i] * weights[i][j];
        }
    }
    return output;
}

// Sigmoid activation
float sigmoid(float x) {
    return 1.0f / (1.0f + std::exp(-x));
}

// Tanh activation
float tanh_activation(float x) {
    return std::tanh(x);
}

// ReLU activation
float relu(float x) {
    return std::max(0.0f, x);
}

// LSTM cell computation
struct LSTMState {
    std::vector<float> h;  // hidden state
    std::vector<float> c;  // cell state
    
    LSTMState(int units) : h(units, 0.0f), c(units, 0.0f) {}
};

LSTMState lstm_step(const std::vector<float>& input,
                    const LSTMState& prev_state,
                    const std::vector<std::vector<float>>& W_i,  // Input weights
                    const std::vector<std::vector<float>>& W_h,  // Recurrent weights
                    const std::vector<float>& bias) {
    
    int units = prev_state.h.size();
    LSTMState new_state(units);
    
    // Concatenate input and previous hidden state
    std::vector<float> combined;
    combined.insert(combined.end(), input.begin(), input.end());
    combined.insert(combined.end(), prev_state.h.begin(), prev_state.h.end());
    
    // Compute gates (input, forget, cell, output)
    std::vector<float> gates(units * 4, 0.0f);
    
    // W_i * x + W_h * h + b
    for (int i = 0; i < units * 4; i++) {
        float sum = bias[i];
        
        // Input part
        for (size_t j = 0; j < input.size(); j++) {
            sum += input[j] * W_i[j][i];
        }
        
        // Recurrent part
        for (int j = 0; j < units; j++) {
            sum += prev_state.h[j] * W_h[j][i];
        }
        
        gates[i] = sum;
    }
    
    // Split into 4 gates and apply activations
    for (int i = 0; i < units; i++) {
        float i_gate = sigmoid(gates[i]);              // Input gate
        float f_gate = sigmoid(gates[units + i]);      // Forget gate
        float g_gate = tanh_activation(gates[2*units + i]);  // Cell gate
        float o_gate = sigmoid(gates[3*units + i]);    // Output gate
        
        // Update cell state
        new_state.c[i] = f_gate * prev_state.c[i] + i_gate * g_gate;
        
        // Update hidden state
        new_state.h[i] = o_gate * tanh_activation(new_state.c[i]);
    }
    
    return new_state;
}

// Dense layer
std::vector<float> dense_layer(const std::vector<float>& input,
                               const std::vector<std::vector<float>>& weights,
                               const std::vector<float>& bias,
                               const std::string& activation = "none") {
    
    std::vector<float> output = matmul(input, weights);
    
    // Add bias and apply activation
    for (size_t i = 0; i < output.size(); i++) {
        output[i] += bias[i];
        
        if (activation == "relu") {
            output[i] = relu(output[i]);
        } else if (activation == "sigmoid") {
            output[i] = sigmoid(output[i]);
        } else if (activation == "tanh") {
            output[i] = tanh_activation(output[i]);
        }
    }
    
    return output;
}

class LSTMModelInference {
private:
    json weights_data;
    int lstm_units;
    int input_size;
    
    std::vector<std::vector<float>> lstm_W_i, lstm_W_h, dense1_W, dense2_W;
    std::vector<float> lstm_bias, dense1_bias, dense2_bias;
    
public:
    LSTMModelInference(const std::string& weights_json_path) {
        // Load weights from JSON
        std::ifstream f(weights_json_path);
        weights_data = json::parse(f);
        
        // Extract LSTM weights
        auto lstm_weights = weights_data["lstm"]["weights"];
        lstm_W_i = lstm_weights[0].get<std::vector<std::vector<float>>>();
        lstm_W_h = lstm_weights[1].get<std::vector<std::vector<float>>>();
        lstm_bias = lstm_weights[2].get<std::vector<float>>();
        
        lstm_units = lstm_bias.size() / 4;
        input_size = lstm_W_i.size();
        
        // Extract Dense layer 1 weights
        auto dense1_weights = weights_data["dense"]["weights"];
        dense1_W = dense1_weights[0].get<std::vector<std::vector<float>>>();
        dense1_bias = dense1_weights[1].get<std::vector<float>>();
        
        // Extract Dense layer 2 (output) weights
        auto dense2_weights = weights_data["dense_1"]["weights"];
        dense2_W = dense2_weights[0].get<std::vector<std::vector<float>>>();
        dense2_bias = dense2_weights[1].get<std::vector<float>>();
        
        std::cout << "Model loaded successfully!" << std::endl;
        std::cout << "  LSTM units: " << lstm_units << std::endl;
        std::cout << "  Input size: " << input_size << std::endl;
    }
    
    float predict(const std::vector<std::vector<float>>& sequence) {
        // Initialize LSTM state
        LSTMState state(lstm_units);
        
        // Process sequence through LSTM
        for (const auto& input_step : sequence) {
            state = lstm_step(input_step, state, lstm_W_i, lstm_W_h, lstm_bias);
        }
        
        // Use final hidden state for Dense layers
        auto dense1_out = dense_layer(state.h, dense1_W, dense1_bias, "relu");
        
        // Output layer (sigmoid for binary classification)
        auto output = dense_layer(dense1_out, dense2_W, dense2_bias, "sigmoid");
        
        return output[0];  // Binary classification output
    }
    
    int predict_class(const std::vector<std::vector<float>>& sequence, float threshold = 0.5f) {
        float prob = predict(sequence);
        return (prob >= threshold) ? 1 : 0;
    }
};

// Example usage
int main() {
    try {
        // Load model
        LSTMModelInference model("llmnr_lstm_model_weights.json");
        
        // Example input (1 timestep, 8115 features)
        std::vector<std::vector<float>> input_sequence = {
            std::vector<float>(8115, 0.0f)  // Replace with actual data
        };
        
        // Make prediction
        float probability = model.predict(input_sequence);
        int predicted_class = model.predict_class(input_sequence);
        
        std::cout << "Prediction probability: " << probability << std::endl;
        std::cout << "Predicted class: " << predicted_class << std::endl;
        
        return 0;
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
}
""")
    
    print(f"+ C++ implementation saved to: {output_path}")
    print(f"\nCompile with:")
    print(f"  g++ -std=c++17 -O3 {output_path} -o lstm_inference")
    print(f"\nRequires nlohmann/json library:")
    print(f"  Download from: https://github.com/nlohmann/json")


# ===========================
# Approach 4: SavedModel format (for TensorFlow C++ API)
# ===========================

def export_to_saved_model(model, output_dir='saved_model'):
    """
    Export as TensorFlow SavedModel for C++ TensorFlow API.
    Best for: Using TensorFlow C++ library directly
    """
    print("\n" + "="*60)
    print("APPROACH 4: TensorFlow SavedModel")
    print("="*60)
    
    try:
        # Keras 3 uses export() for SavedModel format
        model.export(output_dir)
        
        print(f"+ Model saved to: {output_dir}/")
        print(f"\nC++ Usage:")
        print(f"  1. Include TensorFlow C++ API")
        print(f"  2. Load with: tensorflow::LoadSavedModel()")
        print(f"  3. Run inference with session->Run()")
        
        return output_dir
        
    except Exception as e:
        print(f"- SavedModel export failed: {e}")
        return None


# ===========================
# Complete Export Script
# ===========================

def export_all_formats(model, base_name='lstm_model'):
    """Export model in all formats."""
    print("\n" + "="*70)
    print(" "*20 + "MODEL EXPORT SUITE")
    print("="*70)
    
    results = {}
    
    # 1. TensorFlow Lite
    results['tflite'] = export_to_tflite(model, f'{base_name}.tflite')
    results['tflite_quantized'] = export_to_tflite(
        model, f'{base_name}_quantized.tflite', quantize=True
    )
    
    # 2. ONNX
    results['onnx'] = export_to_onnx(model, f'{base_name}.onnx')
    
    # 3. Pure C++ weights
    results['cpp_weights'] = export_weights_to_cpp_header(model, f'{base_name}_weights.h')
    
    # 4. SavedModel
    results['saved_model'] = export_to_saved_model(model, f'{base_name}_saved')
    
    print("\n" + "="*70)
    print("EXPORT COMPLETE - Comparison:")
    print("="*70)
    print(f"\n{'Format':<20} {'Best For':<30} {'Dependencies'}")
    print("-" * 70)
    print(f"{'TFLite':<20} {'Embedded/Mobile':<30} {'TFLite runtime'}")
    print(f"{'ONNX':<20} {'Cross-platform':<30} {'ONNX Runtime'}")
    print(f"{'Pure C++':<20} {'No dependencies':<30} {'None (DIY)'}")
    print(f"{'SavedModel':<20} {'TensorFlow ecosystem':<30} {'TensorFlow C++'}")
    print("="*70)
    
    return results


# ===========================
# Usage
# ===========================

if __name__ == "__main__":
    # Load your trained model
    model = keras.models.load_model('/home/gomine/projects/ns-project/llmnr-detector/models/lstm_llmnr_model_final.keras')
    
    print("Model Summary:")
    model.summary()
    
    # Export in all formats
    export_all_formats(model, 'llmnr_lstm_model')
    
    print("\n" + "="*70)

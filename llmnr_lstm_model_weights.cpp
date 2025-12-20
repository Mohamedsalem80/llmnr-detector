#include "llmnr_lstm_model_weights.h"
#include <iostream>
#include <fstream>
#include <vector>
#include <cmath>
#include "json.hpp"  // nlohmann/json for JSON parsing

using json = nlohmann::json;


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
        LSTMModelInference model("lstm_weights.json");
        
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
